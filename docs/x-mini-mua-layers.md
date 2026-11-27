# x-mini-mua 分层还原

已还原本构建的 **会话密钥生成、两段封包及其完整编码链**，Python 实现见 [xmini/mua.py](../algorithm/xmini/mua.py)。复现结果与既有 trace 的完整 1877 字符输出逐字节相同。

```text
随机私钥 r32 ── X25519(r, 9) ───────────────────────→ A.k
          └── X25519(r, 内置对端公钥) → shared32
                                             ├─ 前16字节：AES key
                                             └─ 后16字节：AES IV
随机值 s64 ── 小写 hex ────────────────────────────→ A.s
配置、计数器、uniform_id、统计快照 ─────────────────→ A 其余字段

A = Base64URL(紧凑 JSON 元数据)，去掉 padding
B = Base64URL(AES-128-CBC(PKCS#7(zlib(采集 JSON)))), 去掉 padding
x-mini-mua = A + "." + B + "."
```

设备采集 JSON、统计快照、计数器、缓存的 `uniform_id` 是输入，不能由任意一组 URL/body 推导出来。实现覆盖这些输入到最终字符串的算法，并提供会话创建；它不模拟 Android 采集器，也不伪造设备证明字段。96 个采集字段中尚未逐一确认的采集 API，仍与已验证的密码运算分开记录。

## 样本与验证口径

ELF 为 `artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so`，SHA-256 为 `b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`。下文 native 地址均为 ELF 相对偏移。

主样本为 `qbdi_20261126_104131_libtiny.so+0x186b28_1.txt`，trace ID `8cc5fa66-49fe-4201-ab6f-a9e9b2a4e7c0`，基址 `0x79baa02000`。行号为 trace 物理行号。测试向量独立保存在 [xmini_mua_vectors.json](../harness/fixtures/xmini_mua_vectors.json)，不依赖完整 trace 数据库才能运行回归测试。

验证分为三类：

- **真实签名 trace**：输入长度、key/IV 的实际读取、两个 Base64 调用、最终 JNI 字符串；由实际密文解出的明文重新压缩/加密后完全一致。
- **原始 native 代码离线执行**：X25519 三组对拍；确定性熵替换后的会话初始化；四组封包；三个能区分 Base64 字母表的输入。
- **静态代码及只读内存**：初始化路径、对端公钥、`/dev/urandom`、`data.u` 与 `uniform_id`。本次没有新抓 profile 接口的原始 HTTP 响应包。

## Layer 1：两段字符串与最终输出

本次结果为：

```text
eyJhIjoiRUNGQUFGMDEiLCJjIjo2NiwiayI6IjIyMjQ3MTFhNTJkM2I5NDc2Yzg0MmFjMDdkYTU5MmYyNzIwNTM5NTk5N2JlODA1YjU0NDI4YWVjMTMzOGUwNGQiLCJwIjoiYSIsInMiOiI1MTlmYmE5NTQ1YzdjNzU3Yzk3OTQ5MmY1ODhjNWZmZGI1N2UwOGY0OTY1ZDdlZTA4YTI0OTVhMGIyMTExMThlODNlZmRiOGE5YTIyNDYxNDg0OGY5NWU1MmZiYjQxN2JlMDZmNWYzYWFkN2FiM2MzZWJjODRjZGQwZjViZDEzNSIsInQiOnsiYyI6NzYsImQiOjQsImYiOjAsInMiOjQwOTgsInQiOjgyNTcxLCJ0dCI6WzFdfSwidSI6IjAwMDAwMDAwNmFlNWQ2YWY0MWQzMWRjOWE0MTBhYzhlYjQzMGE2OGMiLCJ2IjoiMi4xMC41In0.MI9h99KISfY748At0zd5J6opaj_ELt71KxxXXqY02nhr21coKYwOLBmV237vI9V7H0kWh7-SmkT88cqvyg_DfnyTKXi1V4zCvTvcgQCafI69rpQGH3f-fZ-PIiOfT3lD9GyE72N9zM5Elp7QiYcJqnoCBYUe4ncVtI8RSssLDNzd3BTLsDw_vhYlV3Vwg7vmxix4qT5U8_RdIpyFPTzd3nos-6YvC03VX8kay304Y_qN_wd1pDuCW8dVbyIfu5d7V7Im0llQf8_r7mOgE7-x0BlzEF0iX-kWooXrq5WKCY8GXVZ7hkhnBRPIziQnIjW2E6jfDsN4k3IKKL-tX2hDJkYaf3cnWf7qYAARaywbcCoTbgwzL_7uTtCsR3oxazHrYURCvn6ZscX9GJuGE_aCXxZ2iWDsHyYu3L39k6X5V8iMs5g5MxCKm0p4sgmP0QRwMG0MXKIhdHFRJtCBXVa3qAeYei3i3P2aDSL8x4mEmPJIJDNenW3HfBGaefYbXgxpI1FoG69xun3QJnx-BNlflbjTfB7mPFF_6sX30yq2GadENoKqofjHDOEPvnnINXduCPnrsCz0hArzPHvZROconNwHR9sEFpOmmtnzTq0RomdkRMgkVc-rgroAK1nLP9oQX8X93GVV32YcCgMUwLdImIOxW62vMJLrfrG6LKV7HCvgnQlyeE9wPxUzj8oskjcgYUg2z0t-2PGlwLuyaw7UT-Lyw3UMbTH67xzhLVN3wN5Yy6S-0q8NJ0dV0lLePNVOe2JKqcJXzSFC4611xd88_jaccWPetpoYJZVa5_7oxsIxYi3Vp3LBsdhDuTvoi-P4NGsr2ZS95b44mJyndy_49gXVqRpvY0F7nK_XdnG6dpMU3jf0VmMbEIpc9PLPIqcbeVe43p0XSl4Dt-jYHz-bKtTSYNe9PDp2z83Kq4qrkzqLbDhwr9fzXIbC_fipMMeId1KjQpF83JNpkXHjp-3clBhpeVZUQmPtRB4FirWdo5Mn6oL0QgqjbgPu3QhyiS5pDlkjq0rSydEyYTpQMQpZ5QPyJLBy0L-X6_wiqtu0mpRDQsm-bvaooWe5ScElza-skLndMG3m3PpX0gDzKzspvE-L81GhuebTS63zAqexaRbEj9mSwCW8K3NcerRXV1EwNZnEIKe_TLtS-0z1e9zl3NsS3gkr-0cKF-eeRvW1vodIYIOVJYk5aXXfvmSVKXr3qhAzAzFIPz9l9qzvMU1cbSfHCrx3CgzMcMuwkyMpHC9KUq_HWWh_zaAr5mbWeIERrsBmeR6CvM0MMnHvwyujfBKRKrvXEbUUnVQnWmZuueEg7INO66Rx6zT8Wr9rLDpq2cEsNzz3JpdckVZr9_x9dFNCw6EpZxAKbPQd_t5qo5fAS4OgFLGafwxp8xeds-XW.
```

| 部分 | 编码前 | 编码后 | 内容 |
|---|---:|---:|---|
| A | 350 B | 467 字符 | JSON 元数据 |
| 第一个点 | — | 1 字符 | 分隔符 |
| B | 1056 B | 1408 字符 | AES-CBC 密文 |
| 最后一个点 | — | 1 字符 | 必须保留 |
| 总计 | — | 1877 字符 | `A.B.` |

两段都走 `[0x50E2DC, 0x50F26C)`，本次调用参数均为 `X2=1, X3=0`：选择 URL-safe 字母表 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_`，不保留 `=`。不能因为 A 恰好没有出现特殊字符，就称 A 使用标准 `+/` 字母表。

原生离线输入 `fb ff ff` 输出 `-___`，而不是标准 Base64 的 `+///`；`78 78` 输出 `eHg`，而不是 `eHg=`。A 和 B 使用同一组标志。

| trace 行 | 位置 | 输入 / 输出 |
|---:|---|---|
| 68051 | `sub_50E2DC` | `X0=0x7b3f437550, X1=350, X2=1, X3=0`，编码 A |
| 1965701 | `sub_50E2DC` | `X0=0x7b9f439750, X1=1056, X2=1, X3=0`，编码 B |
| 178075 / 178510 | `0x212DD8 / 0x210578` | 向输出字符串追加 A，再追加 `.` |
| 2325398–2325919 | 消息组装路径 | 完整 mua 写入 sig/s1 公共消息的偏移 2042 |
| 11663152 / 11663279 | JNI NewStringUTF | `x-mini-mua` 名称 / 完整值 |

旧文档“mua 不存在独立缓冲、只在 sig 消息中拼接”的说法撤销：追踪到签名消息里的拷贝不足以证明不存在独立输出字符串。`sub_20C640` 本身已经在字符串对象中追加 A 和点号。

## Layer 2：A 的字段来源与序列化

本次 A 的原始 JSON：

```json
{
  "a": "ECFAAF01",
  "c": 66,
  "k": "2224711a52d3b9476c842ac07da592f27205395997be805b54428aec1338e04d",
  "p": "a",
  "s": "519fba9545c7c757c979492f588c5ffdb57e08f4965d7ee08a2495a0b211118e83efdb8a9a224614848f95e52fbb417be06f5f3aad7ab3c3ebc84cdd0f5bd135",
  "t": {
    "c": 76,
    "d": 4,
    "f": 0,
    "s": 4098,
    "t": 82571,
    "tt": [
      1
    ]
  },
  "u": "000000006ae5d6af41d31dc9a410ac8eb430a68c",
  "v": "2.10.5"
}
```

| 字段 | 本次值 / 长度 | 已确认来源 |
|---|---|---|
| `a` | `ECFAAF01` | 配置字符串 `std::string @ 0x8D3C08`；初始化 setter 接收，不是加密函数里写死的字节 |
| `c` | 66 | 签名时的计数器，与 s1 外层和 SHA 输入追加值一致 |
| `k` | 64 hex / 32 B | `X25519(随机私钥, 基点9)` 的公钥，`0x8D68F0` |
| `p` | `a` | 本 Android 构建的平台标记 |
| `s` | 128 hex / 64 B | 初始化时从随机数函数取得的会话字节，`0x8D2B18` |
| `t` | 六项对象 | `sub_2ECA2C` 读取的状态快照，有有效标志时加入 |
| `u` | 40 字符 | `std::string @ 0x8D6AD8`，来源与缓存见下节 |
| `v` | `2.10.5` | 本构建 Tiny SDK 版本字符串 |

`k/s` 在 `sub_50C2E4` 中转为小写 hex：s 调用行 `37867`，输入 `0x79bb2d4b18`、64 B；k 调用行 `43313`，输入 `0x79bb2d88f0`、32 B。

`s` 的名字和 64 字节长度不能证明它是签名。两条初始化路径均调用 `sub_510E60(...,64)` 填充它；确定性熵替换后，输出 s 与提供的 64 字节完全一致。

JSON 使用紧凑、按键排序的 UTF-8 序列化，不加入空格。原生 JSON 序列化调用点为 `0x20FC30`，trace 行 `46464`。本样本 Python `json.dumps(..., sort_keys=True, ensure_ascii=False, separators=(",",":"))` 与原始 350 字节完全相同。

### u：profile 下发与 uniform_id 缓存

`sub_2895C8` 在 `0x289738` 设置 URL 索引 0，并在 `0x28975C` 调用 `sub_2D3A80(0)`；当前索引 0 对应 `https://as.xiaohongshu.com/api/v1/profile/android`。

响应查找 `data` 后再查 `u`，对应调用点 `0x28A078 / 0x28A254`。字符串指针槽 `0x8D47B0 / 0x8D47A0` 的当前内存内容已读取，分别是 `data / u`。随后 `0x289A7C` 调用 `sub_1BD354` 更新全局字符串并持久化，逻辑存储键 `qword_8D3378 → "uniform_id"`。

缓存恢复函数为 `sub_1BD1A8`，读取 `uniform_id` 后更新 `0x8D6AD8`。签名时在 `0x20E154`、trace 行 `36899` 加锁复制该字符串，本次为 `000000006ae5d6af41d31dc9a410ac8eb430a68c`；另一运行窗口的只读内存仍为相同值。

因此实现把 `u` 作为缓存/服务端输入，不根据其 40-hex 外观猜测一个本地 SHA-1 或时间戳拼接算法。

### t：统计快照，不是加密常量

`sub_2ECA2C` 在 trace 行 `29597` 被调用，通过自旋锁复制 `0x8DB140` 的状态到 `0x797c84d6a0`。`snapshot+104` 为有效标志；无有效快照时不加入 t。

| JSON 字段 | 本次值 | 快照来源 |
|---|---:|---|
| `c` | 76 | `+0x60` 的 64 位值；行 30062 |
| `d` | 4 | `+0x14` 的有符号 32 位值；行 30457 |
| `t` | 82571 | `+0x20` 的 64 位值；行 30890 |
| `s` | 4098 | `+0x58` 的有符号 32 位值；行 31384 |
| `f` | 0 | `+0x18` 的 32 位值；行 31829 |
| `tt` | `[1]` | 从快照中的集合/映射内容构造数组 |

这些数值的读取位置已确认，具体统计事件的含义尚未逐项追完。实现接收完整 stats 对象，不把本次观测值当作默认常量；传入 `None` 表示不输出 t。

## Layer 3：采集 JSON → zlib → PKCS#7 → AES-CBC

本次 B 的输入是 **96 个顶层字段、2217 字节 JSON**，不是 1024 字节签名加 32 字节摘要。

```text
2217 B JSON
  → zlib deflate 默认压缩级别（包含 zlib 头与 Adler-32 尾）
1051 B 压缩数据，起始 78 9c
  → PKCS#7，补 05 05 05 05 05
1056 B 填充后数据
  → AES-128-CBC
1056 B 密文
  → Base64URL、去 padding
1408 字符 B
```

| 范围 / 位置 | 功能 | 主要证据 |
|---|---|---|
| `[0x1BFA48,0x1BFDC4)` | 压缩、填充、AES、Base64 包装 | 入口行 442561，`X0=0x7bbf6278a0, X1=0x8A9` |
| `sub_50BE00` | zlib 包装 | 入口行 442616；调用 `deflateInit_(level=-1)`、`deflate`、`deflateEnd` |
| `sub_50F26C` | 按 16 字节块做 PKCS#7 | 入口行 444417，`X1=16` |
| `sub_510478` | AES 包装 | 入口行 445912，key/IV 长度均 16 |
| `sub_5DB850` | 密钥展开 | 行 445930，读取 key |
| `sub_5DBFD0` | CBC 块处理 | 行 462870，数据长 `0x420=1056` |
| `sub_5E27A8` | AES 内部位转置/输出整理 | 共 66 次，分别对应 66 个 16 字节块；不是签名生成函数 |
| `sub_50E2DC` | 无 padding 的 Base64URL | 行 1965701 |

本次实际参数：

```text
key @ 0x8D68D0 = abf8c9af785239c0aa1a45230a25f0a4
iv  @ 0x8D68E0 = 118afc20b2cc637a5137e513053d5f5d
```

key 从 trace 行 `446220/446224/446226/446228` 的四个小端 32 位读取恢复；IV 对应 `462653/462657/462659/462661`。它们是当前会话的值，不能硬编码成跨启动通用密钥。

用这些参数对真实密文做 OpenSSL AES-128-CBC 解密，得到 1051 字节合法 zlib 流；解压得到 2217 字节 JSON。Python 默认 `zlib.compress` 重压缩与该压缩流逐字节相同；纯 Python AES 重加密与全部 1056 字节真实密文相同。

原生离线封包验证保留原始填充、AES 和 Base64 指令，只以 Python 替换外部 zlib 压缩服务；对真实明文、空对象、中文 JSON、长字符串四组输入均完全一致。这里没有把 Python zlib 服务替换误称为重新执行了原始 deflate 库。

### 明文采集内容

完整明文如下，保留原始字段类型和键顺序：

```json
{"x0":"com.xingin.xhs","x1":"9.54.0","x10":"google/flame/flame:13/TP1A.220624.014/8819323:user/release-keys","x11":"abfarm-release-rbe-64-00043","x12":"TP1A.220624.014","x120":"0","x13":"release-keys","x131":"0","x14":"user","x146":"7f4ebc40b66654c4b968afbd0f1a0c14720cf8e947359dfd777a5857","x15":"8819323","x16":"13","x17":33,"x18":"2022-08-05","x185":"IiGgSsKkCVvEePcp","x186":1795660847550,"x187":1795660845862,"x19":"flame","x194":"1","x2":9540805,"x20":"google","x202":"1","x203":"1","x206":0,"x207":0,"x21":"arm64-v8a,armeabi-v7a,armeabi","x22":"flame","x23":"Google","x231":53701750784,"x232":53701750784,"x234":{"1":1755588161887,"2":1755588161414,"3":1755588161227},"x235":1091000,"x236":10633412608,"x237":10633412608,"x238":"cn","x24":"Pixel 4","x242":[],"x243":1795660844126,"x247":{"0":14.285714285714286,"1":0.0,"2":0.0,"3":0.0,"4":14.285714285714286,"5":0.0},"x25":"flame","x258":4,"x259":1,"x26":"aarch64","x260":1795660892679,"x261":1,"x263":0,"x264":0,"x267":1,"x269":1230768000000,"x27":"4.14.276-g8ae7b4ca8564-ab8715030","x272":0,"x28":"#1 SMP PREEMPT Mon Jun 13 10:05:49 UTC 2022","x289":1795660893062,"x29":"g8150-00123-220708-B-8810441","x290":0,"x293":6297794,"x296":"","x3":1779688097415,"x30":"1080,2280,440","x301":"ABSENT","x302":"9CF7B889208686F2F64F7A40DF81FB23","x303":"MEYCIQCbiM0sUyg3zss3yrX2jjzWcx+NUTcucl4NhzXIjVYA9wIhAIro5EDMaWr3wITSFz6tGaoV3KQUPGbQxkksrGDfhhpK","x304":2,"x305":-3,"x31":71,"x32":1,"x33":2,"x34":100,"x35":95,"x36":1,"x37":0,"x38":1,"x4":1795603480289,"x40":1,"x41":"","x42":"","x43":"wifi","x44":1795660892676,"x45":871,"x5":"BaiDu","x6":1795660808613,"x7":"msmnile","x70":269,"x72":1779691438672,"x73":1795660540645,"x78":10317,"x79":5685,"x8":1657588961000,"x80":1077,"x87":1795660844155,"x9":"TP1A.220624.014","x92":36,"x93":3,"x97":"{\"d1\":\"130|131|420|421\",\"d11\":\"7|8|9\",\"d12\":\"\",\"d13\":\"\",\"d18\":\"1\",\"d19\":\"1\",\"d4\":\"\",\"d6\":\"\",\"d9\":\"\",\"s1\":\"0|0|1|1|0|0|0\",\"s10\":\"0|*|0|*|*\",\"s11\":\"*|0|1\",\"s2\":\"1|*|0\",\"s3\":\"*|0|0|0|0|0|0\",\"s4\":\"*|*|*|*\",\"s5\":\"0|*|*|*|0|0|0|0|0|*|0|0\",\"s6\":\"*|0|0|*|0|0|0|0|0|*|0|0\",\"s7\":\"0|0|0|0\",\"s8\":\"0|0|0|0|0|0|0\",\"s9\":\"*|0|0|0\"}","x98":"30","x99":"204238709"}
```

可直接从值与已知上下文确认的内容包括包名/应用版本、Android 构建信息、机型/品牌/ABI、内核、屏幕参数、网络类型、多个时间与计数、状态集合，以及 `x97` 内嵌的另一份 JSON 字符串。`x302/x303` 等字段的生成器尚未在本轮逐项还原；不能仅凭编码外观为它们指定某个哈希或签名算法。

`x146` 与同次签名的 `x-mini-gid` 完全一致。这意味着 gid 虽然不作为独立一行进入 sig/s1 公共消息，仍可通过 mua 的加密载荷间接影响签名。`x97` 必须保持为字符串，不能擅自转换成嵌套 JSON 对象。

## Layer 4：随机会话 → X25519 → key/IV

两条可见初始化路径是 `sub_29ADC8`，以及 `sub_1D63D8` 内的 `0x1DE044 / 0x1DD0EC / 0x1DD100 / 0x1DD124`。

```python
s = random_bytes(64)
r = random_bytes(32)
k = X25519(r, bytes([9]) + bytes(31))
shared = X25519(r, server_public)
key, iv = shared[:16], shared[16:]
```

`sub_510E60` 打开并读取 `/dev/urandom`；运行时字符串位于 `qword_8E0A80`。随机 s 和私钥是两次独立读取，不能拿 s 的前 32 字节替代私钥。

X25519 包装范围为 `[0x5E8E88,0x5E8F84)`，核心入口 `0x5E8F84`。基点常量 `09 00…00` 位于 `0x113C60`。内置对端公钥由 init_array 中 `sub_155284` 解出，指针经 `0x8D3590` 写到 `0x8D3598`，本构建值为：

```text
c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637
```

输出公钥存放在 `0x8D68F0`；共享值直接写到 `0x8D68D0..0x8D68EF`，随后按前后 16 字节切分。**这段路径没有额外 SHA-256/HKDF 派生步骤。**

Python 的 [crypto/x25519.py](../algorithm/crypto/x25519.py) 使用 Montgomery ladder：小端标量清最低三位、清最高位、置第 254 位；模数 `2^255-19`，`a24=121665`。原生函数与该实现三组对拍通过，其中一组为：

```text
private = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
public  = 8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f
shared  = 6c5081973573d65a86cd5597daccb3b110f1f6dd7764de2c92c0478862ed7663
key     = 6c5081973573d65a86cd5597daccb3b1
iv      = 10f1f6dd7764de2c92c0478862ed7663
```

确定性熵替换后的完整 `sub_29ADC8` 也验证了 s、k、shared 三处全局值以及读取顺序 `[64,32]`。

主签名 trace 开始前会话已经初始化，**没有恢复那一次的随机私钥**。因此完整旧样本对拍使用 trace 中实际读取的 shared/key/IV；密钥生成算法另以控制私钥执行原生函数验证，不能混称为从旧 k 反推出私钥。

## Python 使用与输入边界

```python
from algorithm.xmini.mua import Session

session = Session.create()  # 创建一次；后续请求复用该会话
mua = session.encode(
    payload=collected_json_bytes,
    counter=counter,
    uniform_id=cached_uniform_id,
    stats=stats_snapshot,   # 无有效快照时传 None
)
```

`Session.create(private_key=..., random_s=...)` 支持固定输入复现；默认使用本构建的内置对端公钥，也允许显式传入其他公钥。`encode_mua(metadata,payload,key,iv)` 可直接使用已捕获的会话状态重放。生产算法仅依赖 Python 标准库，AES 复用 [crypto/aes.py](../algorithm/crypto/aes.py)。

`payload` 和 `metadata` 支持字典或已序列化 bytes。本次两个字典的 Python 序列化均与 native 一致；不同语言/库对部分浮点数、指数格式可能不同，要求逐字节对拍时应传入原始 JSON bytes，不能任意格式化后再加密。压缩器版本也可能影响跨环境逐字节结果；本机默认 zlib 已与本样本的 1051 字节流核对。

新会话生成出的 k、s、密文自然不同于旧样本；生成结构正确的 mua 也不等于已验证服务端接纳任意提供的设备采集内容。本轮完成的是本构建的客户端算法及样本对拍。

## 回归验证与证据脚本

```sh
python3 -m unittest harness.test_xmini_mua harness.test_xmini_s1 -v
```

共 12 个测试通过，其中 mua 7 个、原有 s1 5 个。mua 测试覆盖完整旧样本、Session 状态恢复、三组原生 X25519 向量、原生会话初始化、四组原生加密封包、三组原生 Base64 输入和会话复用。

原始 ELF 离线复验脚本为 `artifacts/scripts/probe_mua_session.py`、`artifacts/scripts/probe_mua_pipeline.py`。原生快照及结果在 `artifacts/emu_out/mua/`。这些中间产物可用于继续分析；持久化的回归向量在 `harness/fixtures/`。

后续未完成项是采集层：96 个 x 字段的逐项生成器、t 中各统计项的事件语义，以及服务端 u 的内部生成规则。已验证的 zlib/AES/X25519/Base64 不再列为待还原项。

## 完整字节样本

### A 输入：350 字节元数据 JSON

```text
0000  7b 22 61 22 3a 22 45 43 46 41 41 46 30 31 22 2c
0010  22 63 22 3a 36 36 2c 22 6b 22 3a 22 32 32 32 34
0020  37 31 31 61 35 32 64 33 62 39 34 37 36 63 38 34
0030  32 61 63 30 37 64 61 35 39 32 66 32 37 32 30 35
0040  33 39 35 39 39 37 62 65 38 30 35 62 35 34 34 32
0050  38 61 65 63 31 33 33 38 65 30 34 64 22 2c 22 70
0060  22 3a 22 61 22 2c 22 73 22 3a 22 35 31 39 66 62
0070  61 39 35 34 35 63 37 63 37 35 37 63 39 37 39 34
0080  39 32 66 35 38 38 63 35 66 66 64 62 35 37 65 30
0090  38 66 34 39 36 35 64 37 65 65 30 38 61 32 34 39
00a0  35 61 30 62 32 31 31 31 31 38 65 38 33 65 66 64
00b0  62 38 61 39 61 32 32 34 36 31 34 38 34 38 66 39
00c0  35 65 35 32 66 62 62 34 31 37 62 65 30 36 66 35
00d0  66 33 61 61 64 37 61 62 33 63 33 65 62 63 38 34
00e0  63 64 64 30 66 35 62 64 31 33 35 22 2c 22 74 22
00f0  3a 7b 22 63 22 3a 37 36 2c 22 64 22 3a 34 2c 22
0100  66 22 3a 30 2c 22 73 22 3a 34 30 39 38 2c 22 74
0110  22 3a 38 32 35 37 31 2c 22 74 74 22 3a 5b 31 5d
0120  7d 2c 22 75 22 3a 22 30 30 30 30 30 30 30 30 36
0130  61 65 35 64 36 61 66 34 31 64 33 31 64 63 39 61
0140  34 31 30 61 63 38 65 62 34 33 30 61 36 38 63 22
0150  2c 22 76 22 3a 22 32 2e 31 30 2e 35 22 7d
```

### B 输入：2217 字节采集 JSON

```text
0000  7b 22 78 30 22 3a 22 63 6f 6d 2e 78 69 6e 67 69
0010  6e 2e 78 68 73 22 2c 22 78 31 22 3a 22 39 2e 35
0020  34 2e 30 22 2c 22 78 31 30 22 3a 22 67 6f 6f 67
0030  6c 65 2f 66 6c 61 6d 65 2f 66 6c 61 6d 65 3a 31
0040  33 2f 54 50 31 41 2e 32 32 30 36 32 34 2e 30 31
0050  34 2f 38 38 31 39 33 32 33 3a 75 73 65 72 2f 72
0060  65 6c 65 61 73 65 2d 6b 65 79 73 22 2c 22 78 31
0070  31 22 3a 22 61 62 66 61 72 6d 2d 72 65 6c 65 61
0080  73 65 2d 72 62 65 2d 36 34 2d 30 30 30 34 33 22
0090  2c 22 78 31 32 22 3a 22 54 50 31 41 2e 32 32 30
00a0  36 32 34 2e 30 31 34 22 2c 22 78 31 32 30 22 3a
00b0  22 30 22 2c 22 78 31 33 22 3a 22 72 65 6c 65 61
00c0  73 65 2d 6b 65 79 73 22 2c 22 78 31 33 31 22 3a
00d0  22 30 22 2c 22 78 31 34 22 3a 22 75 73 65 72 22
00e0  2c 22 78 31 34 36 22 3a 22 37 66 34 65 62 63 34
00f0  30 62 36 36 36 35 34 63 34 62 39 36 38 61 66 62
0100  64 30 66 31 61 30 63 31 34 37 32 30 63 66 38 65
0110  39 34 37 33 35 39 64 66 64 37 37 37 61 35 38 35
0120  37 22 2c 22 78 31 35 22 3a 22 38 38 31 39 33 32
0130  33 22 2c 22 78 31 36 22 3a 22 31 33 22 2c 22 78
0140  31 37 22 3a 33 33 2c 22 78 31 38 22 3a 22 32 30
0150  32 32 2d 30 38 2d 30 35 22 2c 22 78 31 38 35 22
0160  3a 22 49 69 47 67 53 73 4b 6b 43 56 76 45 65 50
0170  63 70 22 2c 22 78 31 38 36 22 3a 31 37 39 35 36
0180  36 30 38 34 37 35 35 30 2c 22 78 31 38 37 22 3a
0190  31 37 39 35 36 36 30 38 34 35 38 36 32 2c 22 78
01a0  31 39 22 3a 22 66 6c 61 6d 65 22 2c 22 78 31 39
01b0  34 22 3a 22 31 22 2c 22 78 32 22 3a 39 35 34 30
01c0  38 30 35 2c 22 78 32 30 22 3a 22 67 6f 6f 67 6c
01d0  65 22 2c 22 78 32 30 32 22 3a 22 31 22 2c 22 78
01e0  32 30 33 22 3a 22 31 22 2c 22 78 32 30 36 22 3a
01f0  30 2c 22 78 32 30 37 22 3a 30 2c 22 78 32 31 22
0200  3a 22 61 72 6d 36 34 2d 76 38 61 2c 61 72 6d 65
0210  61 62 69 2d 76 37 61 2c 61 72 6d 65 61 62 69 22
0220  2c 22 78 32 32 22 3a 22 66 6c 61 6d 65 22 2c 22
0230  78 32 33 22 3a 22 47 6f 6f 67 6c 65 22 2c 22 78
0240  32 33 31 22 3a 35 33 37 30 31 37 35 30 37 38 34
0250  2c 22 78 32 33 32 22 3a 35 33 37 30 31 37 35 30
0260  37 38 34 2c 22 78 32 33 34 22 3a 7b 22 31 22 3a
0270  31 37 35 35 35 38 38 31 36 31 38 38 37 2c 22 32
0280  22 3a 31 37 35 35 35 38 38 31 36 31 34 31 34 2c
0290  22 33 22 3a 31 37 35 35 35 38 38 31 36 31 32 32
02a0  37 7d 2c 22 78 32 33 35 22 3a 31 30 39 31 30 30
02b0  30 2c 22 78 32 33 36 22 3a 31 30 36 33 33 34 31
02c0  32 36 30 38 2c 22 78 32 33 37 22 3a 31 30 36 33
02d0  33 34 31 32 36 30 38 2c 22 78 32 33 38 22 3a 22
02e0  63 6e 22 2c 22 78 32 34 22 3a 22 50 69 78 65 6c
02f0  20 34 22 2c 22 78 32 34 32 22 3a 5b 5d 2c 22 78
0300  32 34 33 22 3a 31 37 39 35 36 36 30 38 34 34 31
0310  32 36 2c 22 78 32 34 37 22 3a 7b 22 30 22 3a 31
0320  34 2e 32 38 35 37 31 34 32 38 35 37 31 34 32 38
0330  36 2c 22 31 22 3a 30 2e 30 2c 22 32 22 3a 30 2e
0340  30 2c 22 33 22 3a 30 2e 30 2c 22 34 22 3a 31 34
0350  2e 32 38 35 37 31 34 32 38 35 37 31 34 32 38 36
0360  2c 22 35 22 3a 30 2e 30 7d 2c 22 78 32 35 22 3a
0370  22 66 6c 61 6d 65 22 2c 22 78 32 35 38 22 3a 34
0380  2c 22 78 32 35 39 22 3a 31 2c 22 78 32 36 22 3a
0390  22 61 61 72 63 68 36 34 22 2c 22 78 32 36 30 22
03a0  3a 31 37 39 35 36 36 30 38 39 32 36 37 39 2c 22
03b0  78 32 36 31 22 3a 31 2c 22 78 32 36 33 22 3a 30
03c0  2c 22 78 32 36 34 22 3a 30 2c 22 78 32 36 37 22
03d0  3a 31 2c 22 78 32 36 39 22 3a 31 32 33 30 37 36
03e0  38 30 30 30 30 30 30 2c 22 78 32 37 22 3a 22 34
03f0  2e 31 34 2e 32 37 36 2d 67 38 61 65 37 62 34 63
0400  61 38 35 36 34 2d 61 62 38 37 31 35 30 33 30 22
0410  2c 22 78 32 37 32 22 3a 30 2c 22 78 32 38 22 3a
0420  22 23 31 20 53 4d 50 20 50 52 45 45 4d 50 54 20
0430  4d 6f 6e 20 4a 75 6e 20 31 33 20 31 30 3a 30 35
0440  3a 34 39 20 55 54 43 20 32 30 32 32 22 2c 22 78
0450  32 38 39 22 3a 31 37 39 35 36 36 30 38 39 33 30
0460  36 32 2c 22 78 32 39 22 3a 22 67 38 31 35 30 2d
0470  30 30 31 32 33 2d 32 32 30 37 30 38 2d 42 2d 38
0480  38 31 30 34 34 31 22 2c 22 78 32 39 30 22 3a 30
0490  2c 22 78 32 39 33 22 3a 36 32 39 37 37 39 34 2c
04a0  22 78 32 39 36 22 3a 22 22 2c 22 78 33 22 3a 31
04b0  37 37 39 36 38 38 30 39 37 34 31 35 2c 22 78 33
04c0  30 22 3a 22 31 30 38 30 2c 32 32 38 30 2c 34 34
04d0  30 22 2c 22 78 33 30 31 22 3a 22 41 42 53 45 4e
04e0  54 22 2c 22 78 33 30 32 22 3a 22 39 43 46 37 42
04f0  38 38 39 32 30 38 36 38 36 46 32 46 36 34 46 37
0500  41 34 30 44 46 38 31 46 42 32 33 22 2c 22 78 33
0510  30 33 22 3a 22 4d 45 59 43 49 51 43 62 69 4d 30
0520  73 55 79 67 33 7a 73 73 33 79 72 58 32 6a 6a 7a
0530  57 63 78 2b 4e 55 54 63 75 63 6c 34 4e 68 7a 58
0540  49 6a 56 59 41 39 77 49 68 41 49 72 6f 35 45 44
0550  4d 61 57 72 33 77 49 54 53 46 7a 36 74 47 61 6f
0560  56 33 4b 51 55 50 47 62 51 78 6b 6b 73 72 47 44
0570  66 68 68 70 4b 22 2c 22 78 33 30 34 22 3a 32 2c
0580  22 78 33 30 35 22 3a 2d 33 2c 22 78 33 31 22 3a
0590  37 31 2c 22 78 33 32 22 3a 31 2c 22 78 33 33 22
05a0  3a 32 2c 22 78 33 34 22 3a 31 30 30 2c 22 78 33
05b0  35 22 3a 39 35 2c 22 78 33 36 22 3a 31 2c 22 78
05c0  33 37 22 3a 30 2c 22 78 33 38 22 3a 31 2c 22 78
05d0  34 22 3a 31 37 39 35 36 30 33 34 38 30 32 38 39
05e0  2c 22 78 34 30 22 3a 31 2c 22 78 34 31 22 3a 22
05f0  22 2c 22 78 34 32 22 3a 22 22 2c 22 78 34 33 22
0600  3a 22 77 69 66 69 22 2c 22 78 34 34 22 3a 31 37
0610  39 35 36 36 30 38 39 32 36 37 36 2c 22 78 34 35
0620  22 3a 38 37 31 2c 22 78 35 22 3a 22 42 61 69 44
0630  75 22 2c 22 78 36 22 3a 31 37 39 35 36 36 30 38
0640  30 38 36 31 33 2c 22 78 37 22 3a 22 6d 73 6d 6e
0650  69 6c 65 22 2c 22 78 37 30 22 3a 32 36 39 2c 22
0660  78 37 32 22 3a 31 37 37 39 36 39 31 34 33 38 36
0670  37 32 2c 22 78 37 33 22 3a 31 37 39 35 36 36 30
0680  35 34 30 36 34 35 2c 22 78 37 38 22 3a 31 30 33
0690  31 37 2c 22 78 37 39 22 3a 35 36 38 35 2c 22 78
06a0  38 22 3a 31 36 35 37 35 38 38 39 36 31 30 30 30
06b0  2c 22 78 38 30 22 3a 31 30 37 37 2c 22 78 38 37
06c0  22 3a 31 37 39 35 36 36 30 38 34 34 31 35 35 2c
06d0  22 78 39 22 3a 22 54 50 31 41 2e 32 32 30 36 32
06e0  34 2e 30 31 34 22 2c 22 78 39 32 22 3a 33 36 2c
06f0  22 78 39 33 22 3a 33 2c 22 78 39 37 22 3a 22 7b
0700  5c 22 64 31 5c 22 3a 5c 22 31 33 30 7c 31 33 31
0710  7c 34 32 30 7c 34 32 31 5c 22 2c 5c 22 64 31 31
0720  5c 22 3a 5c 22 37 7c 38 7c 39 5c 22 2c 5c 22 64
0730  31 32 5c 22 3a 5c 22 5c 22 2c 5c 22 64 31 33 5c
0740  22 3a 5c 22 5c 22 2c 5c 22 64 31 38 5c 22 3a 5c
0750  22 31 5c 22 2c 5c 22 64 31 39 5c 22 3a 5c 22 31
0760  5c 22 2c 5c 22 64 34 5c 22 3a 5c 22 5c 22 2c 5c
0770  22 64 36 5c 22 3a 5c 22 5c 22 2c 5c 22 64 39 5c
0780  22 3a 5c 22 5c 22 2c 5c 22 73 31 5c 22 3a 5c 22
0790  30 7c 30 7c 31 7c 31 7c 30 7c 30 7c 30 5c 22 2c
07a0  5c 22 73 31 30 5c 22 3a 5c 22 30 7c 2a 7c 30 7c
07b0  2a 7c 2a 5c 22 2c 5c 22 73 31 31 5c 22 3a 5c 22
07c0  2a 7c 30 7c 31 5c 22 2c 5c 22 73 32 5c 22 3a 5c
07d0  22 31 7c 2a 7c 30 5c 22 2c 5c 22 73 33 5c 22 3a
07e0  5c 22 2a 7c 30 7c 30 7c 30 7c 30 7c 30 7c 30 5c
07f0  22 2c 5c 22 73 34 5c 22 3a 5c 22 2a 7c 2a 7c 2a
0800  7c 2a 5c 22 2c 5c 22 73 35 5c 22 3a 5c 22 30 7c
0810  2a 7c 2a 7c 2a 7c 30 7c 30 7c 30 7c 30 7c 30 7c
0820  2a 7c 30 7c 30 5c 22 2c 5c 22 73 36 5c 22 3a 5c
0830  22 2a 7c 30 7c 30 7c 2a 7c 30 7c 30 7c 30 7c 30
0840  7c 30 7c 2a 7c 30 7c 30 5c 22 2c 5c 22 73 37 5c
0850  22 3a 5c 22 30 7c 30 7c 30 7c 30 5c 22 2c 5c 22
0860  73 38 5c 22 3a 5c 22 30 7c 30 7c 30 7c 30 7c 30
0870  7c 30 7c 30 5c 22 2c 5c 22 73 39 5c 22 3a 5c 22
0880  2a 7c 30 7c 30 7c 30 5c 22 7d 22 2c 22 78 39 38
0890  22 3a 22 33 30 22 2c 22 78 39 39 22 3a 22 32 30
08a0  34 32 33 38 37 30 39 22 7d
```

### zlib 输出：1051 字节

AES 输入等于以下全部字节加上 `05 05 05 05 05`，共 1056 字节。

```text
0000  78 9c 75 55 5b 53 ea 48 10 fe 2b 54 f6 cd 35 d8
0010  73 ed 19 de bc 80 c5 5a 58 b8 a2 e7 9c 5a f7 21
0020  89 e1 a2 02 a7 c8 aa a8 f8 df b7 7b 32 42 5c cf
0030  42 91 74 7f dd d3 f7 1e de 92 35 24 9d a4 58 ce
0040  db eb d9 62 32 5b b4 d7 d3 2a d9 4f d6 82 50 df
0050  36 ba 0d 81 63 a5 c9 72 39 79 28 0f c6 0f d9 3c
0060  3e 3b 42 1d 8c 86 e2 b0 2d 25 58 49 ba 42 1f 38
0070  27 bc 92 aa f3 58 95 ab 83 55 f9 50 66 55 99 de
0080  97 2f b5 55 36 9b e5 e3 6c 35 4f 3f 64 ab bc 4c
0090  ad 4e 01 40 ab a0 23 49 e7 3f 56 6b 9c 83 a8 c3
00a0  51 44 7d b1 ad c4 56 ae 89 e2 00 6a c6 12 87 63
00b0  5d e6 85 86 dc 5a 6b 74 a1 73 6f 5d 36 ce 6f 61
00c0  2c 32 28 84 46 09 c5 d8 95 5e a3 32 fe 76 7c 8b
00d0  88 99 71 06 83 05 43 06 62 5e 81 67 83 a2 26 31
00e0  e9 28 c5 84 23 4c 82 94 29 b8 14 4c 90 39 3e d7
00f0  9f 9d 4e 2e ab b3 fb e3 eb a7 6e 39 2c 7e d6 12
0100  b2 20 d0 1b 6b c1 69 34 06 02 88 0d d0 38 2b 19
0110  f4 64 22 d4 3a 9c f3 9c 98 60 92 8a e4 8d 06 07
0120  86 99 5d 7b 82 0c e4 56 0d d4 8e 24 a7 10 08 8c
0130  44 e8 c6 6a 4e d5 7f 72 d9 3e 51 65 96 cf d2 27
0140  dc d2 e1 9c 6c 86 20 d9 de e9 ce 15 17 dd 28 04
0150  81 06 d0 e9 00 c9 af 10 c5 fd 46 61 50 7e c6 18
0160  2a a5 15 ce e1 7e 22 9b 88 16 a4 ab 9a 88 94 f8
0170  1e 8e 53 21 05 78 41 33 12 58 ae 1e 58 a5 b4 90
0180  54 ab 00 e1 57 88 3b 52 2c 42 94 5c b6 e1 6c 5d
0190  3e b4 74 cd 93 e3 bf fe 0e 94 6a 14 9d 0f 07 10
01a0  39 5c 2a aa d0 6d 49 43 20 f4 c7 93 c4 94 05 b4
01b0  21 c4 1e de 2a be f5 af d5 4d 10 87 34 cc a7 42
01c0  1a 8a 2f 14 c7 50 8f 05 13 3c 56 59 b6 2a a6 b6
01d0  8e d2 c2 2e 36 2f 2d fa 00 8a 0f 6d 15 bb 48 da
01e0  91 c0 0f 11 5b 94 0a d0 3a 08 1f 06 49 98 e8 36
01f0  87 88 36 9d b8 ac c4 5c 17 99 33 d4 fd 2c 77 28
0200  0c a8 b0 3c 12 65 b4 c7 05 fc 4d b4 2e 07 c3 d6
0210  f0 cf 6e 77 30 1c b5 06 cb 45 eb 8f c7 45 4b a8
0220  96 80 0e 98 8e f6 ad ab d1 71 8b 27 3f 1c 76 be
0230  11 b3 82 30 c4 92 87 78 e2 c8 03 6d 39 c5 95 d2
0240  62 23 ad c9 51 4a 5d 06 aa 7a 38 e9 21 ba f5 94
0250  98 95 1e d1 87 f2 78 2e 0b 6b 84 4e 21 ed ad 03
0260  8f 5a f0 e0 2b 1e 7c 41 5b b0 2f 25 3d b4 0e 19
0270  28 e0 c1 3e 3c ba ec 9e 8f 6a 9e 47 d8 1f f7 f0
0280  c8 51 21 c1 59 67 7b b2 67 75 0f 0f 35 9c f4 9c
0290  e8 1d d5 9b ad c2 ba 0c ba 3f 8e fb 17 c7 f9 6c
02a0  00 d5 d5 cb 44 bd 56 95 7a 59 7d 97 77 77 af df
02b0  8a f5 ef e7 57 a3 e2 b1 78 d0 e7 d3 d7 ef fd bb
02c0  eb 1f 87 fe b9 3f 3d ec af 96 a6 7b 32 c8 be ad
02d0  d4 73 7f 74 d9 7b b5 ff 9c 66 cb 6b 75 76 71 35
02e0  3c cd 2f d6 f7 f7 d5 ea f4 64 3c 9d fe 3c ab 3d
02f0  51 d7 64 20 68 2c 52 be 42 78 95 90 fb c7 0b 14
0300  de 2a aa f0 68 85 26 f2 22 f8 90 b8 8d 2a 71 95
0310  79 d8 99 d7 b1 fa a0 b4 03 6a 06 43 10 45 22 d6
0320  91 87 bf 26 38 d9 e7 d9 38 ac b9 d6 9f 87 8d 17
0330  41 93 3b 17 42 e2 d1 3d ca 66 27 8f ac da b8 bc
0340  a8 96 82 63 e7 e1 9a 57 f3 c5 ac be 16 90 7c d2
0350  14 32 25 63 d7 bc d0 ca 59 e4 7c 70 b7 73 74 85
0360  59 cd 09 21 27 00 4a 20 d3 34 2f c6 3a 86 19 b5
0370  06 e9 3a f0 36 ae bf e3 7c 00 59 f1 d3 8d 49 13
0380  c1 27 fc af ff 3d 3c c5 a1 38 27 9e 2e 8e d8 73
0390  c8 6f 37 c9 ad b8 49 3a 37 74 9d c3 86 fe 41 36
03a0  5a 02 fd 08 db 67 51 2d c3 8d db f8 88 c8 80 44
03b0  46 35 19 57 db 89 9c 6f 72 ba a1 67 1b b4 df d1
03c0  55 ed 0a 36 14 06 7d f9 0d 51 00 51 b2 b7 e1 df
03d0  5e 44 6b 7d c6 6a 27 55 1d 99 60 b5 1a 50 5b 8d
03e0  ed b7 16 e8 28 d8 db 99 33 5b 1f 7b 9b e6 89 bd
03f0  dd 29 db 30 f7 3f 2a b8 cd 61 0b b9 26 d4 14 f8
0400  66 74 37 c9 7b 68 12 df 38 f5 2d e4 7d f8 3f d5
0410  74 8d 23 f8 e4 fd 5f e9 e8 1b 94
```

### AES 输出：1056 字节密文

```text
0000  30 8f 61 f7 d2 88 49 f6 3b e3 c0 2d d3 37 79 27
0010  aa 29 6a 3f c4 2e de f5 2b 1c 57 5e a6 34 da 78
0020  6b db 57 28 29 8c 0e 2c 19 95 db 7e ef 23 d5 7b
0030  1f 49 16 87 bf 92 9a 44 fc f1 ca af ca 0f c3 7e
0040  7c 93 29 78 b5 57 8c c2 bd 3b dc 81 00 9a 7c 8e
0050  bd ae 94 06 1f 77 fe 7d 9f 8f 22 23 9f 4f 79 43
0060  f4 6c 84 ef 63 7d cc ce 44 96 9e d0 89 87 09 aa
0070  7a 02 05 85 1e e2 77 15 b4 8f 11 4a cb 0b 0c dc
0080  dd dc 14 cb b0 3c 3f be 16 25 57 75 70 83 bb e6
0090  c6 2c 78 a9 3e 54 f3 f4 5d 22 9c 85 3d 3c dd de
00a0  7a 2c fb a6 2f 0b 4d d5 5f c9 1a cb 7d 38 63 fa
00b0  8d ff 07 75 a4 3b 82 5b c7 55 6f 22 1f bb 97 7b
00c0  57 b2 26 d2 59 50 7f cf eb ee 63 a0 13 bf b1 d0
00d0  19 73 10 5d 22 5f e9 16 a2 85 eb ab 95 8a 09 8f
00e0  06 5d 56 7b 86 48 67 05 13 c8 ce 24 27 22 35 b6
00f0  13 a8 df 0e c3 78 93 72 0a 28 bf ad 5f 68 43 26
0100  46 1a 7f 77 27 59 fe ea 60 00 11 6b 2c 1b 70 2a
0110  13 6e 0c 33 2f fe ee 4e d0 ac 47 7a 31 6b 31 eb
0120  61 44 42 be 7e 99 b1 c5 fd 18 9b 86 13 f6 82 5f
0130  16 76 89 60 ec 1f 26 2e dc bd fd 93 a5 f9 57 c8
0140  8c b3 98 39 33 10 8a 9b 4a 78 b2 09 8f d1 04 70
0150  30 6d 0c 5c a2 21 74 71 51 26 d0 81 5d 56 b7 a8
0160  07 98 7a 2d e2 dc fd 9a 0d 22 fc c7 89 84 98 f2
0170  48 24 33 5e 9d 6d c7 7c 11 9a 79 f6 1b 5e 0c 69
0180  23 51 68 1b af 71 ba 7d d0 26 7c 7e 04 d9 5f 95
0190  b8 d3 7c 1e e6 3c 51 7f ea c5 f7 d3 2a b6 19 a7
01a0  44 36 82 aa a1 f8 c7 0c e1 0f be 79 c8 35 77 6e
01b0  08 f9 eb b0 2c f4 84 0a f3 3c 7b d9 44 e7 28 9c
01c0  dc 07 47 db 04 16 93 a6 9a d9 f3 4e ad 11 a2 67
01d0  64 44 c8 24 55 cf ab 82 ba 00 2b 59 cb 3f da 10
01e0  5f c5 fd dc 65 55 df 66 1c 0a 03 14 c0 b7 48 98
01f0  83 b1 5b ad af 30 92 eb 7e b1 ba 2c a5 7b 1c 2b
0200  e0 9d 09 72 78 4f 70 3f 15 33 8f ca 2c 92 37 20
0210  61 48 36 cf 4b 7e d8 f1 a5 c0 bb b2 6b 0e d4 4f
0220  e2 f2 c3 75 0c 6d 31 fa ef 1c e1 2d 53 77 c0 de
0230  58 cb a4 be d2 af 0d 27 47 55 d2 52 de 3c d5 4e
0240  7b 62 4a a9 c2 57 cd 21 42 e3 ad 75 c5 df 3c fe
0250  36 9c 71 63 de b6 9a 18 25 95 5a e7 fe e8 c6 c2
0260  31 62 2d d5 a7 72 c1 b1 d8 43 b9 3b e8 8b e3 f8
0270  34 6b 2b d9 94 bd e5 be 38 98 9c a7 77 2f f8 f6
0280  05 d5 a9 1a 6f 63 41 7b 9c af d7 76 71 ba 76 93
0290  14 de 37 f4 56 63 1b 10 8a 5c f4 f2 cf 22 a7 1b
02a0  79 57 b8 de 9d 17 4a 5e 03 b7 e8 d8 1f 3f 9b 2a
02b0  d4 d2 60 d7 bd 3c 3a 76 cf cd ca ab 8a ab 93 3a
02c0  8b 6c 38 70 af d7 f3 5c 86 c2 fd f8 a9 30 c7 88
02d0  77 52 a3 42 91 7c dc 93 69 91 71 e3 a7 ed dc 94
02e0  18 69 79 56 54 42 63 ed 44 1e 05 8a b5 9d a3 93
02f0  27 ea 82 f4 42 0a a3 6e 03 ee dd 08 72 89 2e 69
0300  0e 59 23 ab 4a d2 c9 d1 32 61 3a 50 31 0a 59 e5
0310  03 f2 24 b0 72 d0 bf 97 eb fc 22 aa db b4 9a 94
0320  43 42 c9 be 6e f6 a8 a1 67 b9 49 c1 25 cd af ac
0330  90 b9 dd 30 6d e6 dc fa 57 d2 00 f3 2b 3b 29 bc
0340  4f 8b f3 51 a1 b9 e6 d3 4b ad f3 02 a7 b1 69 16
0350  c4 8f d9 92 c0 25 bc 2b 73 5c 7a b4 57 57 51 30
0360  35 99 c4 20 a7 bf 4c bb 52 fb 4c f5 7b dc e5 dc
0370  db 12 de 09 2b fb 47 0a 17 e7 9e 46 f5 b5 be 87
0380  48 60 83 95 25 89 39 69 75 df be 64 95 29 7a f7
0390  aa 10 33 03 31 48 3f 3f 65 f6 ac ef 31 4d 5c 6d
03a0  27 c7 0a bc 77 0a 0c cc 70 cb b0 93 23 29 1c 2f
03b0  4a 52 af c7 59 68 7f cd a0 2b e6 66 d6 78 81 11
03c0  ae c0 66 79 1e 82 bc cd 0c 32 71 ef c3 2b a3 7c
03d0  12 91 2a bb d7 11 b5 14 9d 54 27 5a 66 6e b9 e1
03e0  20 ec 83 4e eb a4 71 eb 34 fc 5a bf 6b 2c 3a 6a
03f0  d9 c1 2c 37 3c f7 26 97 5c 91 56 6b f7 fc 7d 74
0400  53 42 c3 a1 29 67 10 0a 6c f4 1d fe de 6a a3 97
0410  c0 4b 83 a0 14 b1 9a 7f 0c 69 f3 17 9d b3 e5 d6
```
