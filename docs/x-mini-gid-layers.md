# x-mini-gid 注册请求加密的分层还原

## 结论与实现范围

已还原 **register 采集明文 → 加密字段 d → 完整 HTTP JSON body**，以及所需的 X25519 会话派生。实现为 [algorithm/xmini/gid.py](../algorithm/xmini/gid.py)，纯 Python 与标准库，复用已有 AES、X25519 实现。

真实请求逐字节对拍结果：

```text
1596 B 采集 JSON（22 个顶层字段）
  → zlib：839 B
  → PKCS#7：补 9 × 09
  → AES-128-CBC：848 B
  → Base64URL 去掉 =：1131 字符 d
  → 加入 a/c/e/g/k/p/s/u/v 并序列化：1834 B 请求 JSON
```

本模块生成的是请求 body，**不是在本地计算服务端 gid**。`data.g` 的服务端生成算法没有被还原。采集 JSON 与 `e` 等业务字段由调用方提供；尤其 `e.tt` 的生成算法不属于这里已实现的加密过程。HTTP 传输、业务请求的 sig/s1、Android 采集器也不在这个模块中。

## register 是否使用 libxyass 的 shield

针对当前 XHS 9.54.0 构建和已捕获的 `/api/v1/register/android` 路径，结论是：**不经过 libxyass 的 shield 拦截器；已还原的 body 加密也不依赖 shield**。业务 HTTP 头的实际名称是 `shield`，不要将它与 libtiny 的 `x-mini-*` 混为一条调用链。

静态路径：

```text
libtiny HTTP 回调 → y1.a
  ├─ rjc.f.i(method, url, body) → 添加 x-mini 签名头
  ├─ rjc.f.c().b() → kud.q1.b() → 仅添加 xy-common-params
  ├─ 调用方 extraHdrs → 本批 register 样本均为 null
  └─ 专用 OkHttpClient.newCall(request).execute()
       客户端 = new OkHttpClient.Builder().dns(d8).build()
       未安装 XhsHttpInterceptor
```

证据位置：

- `artifacts/jadx_out/sources/com/xingin/tiny/internal/y1.java`：独立客户端、签名、追加请求头与发送顺序。
- 同目录 `d5.java` 的注解方法名解码为 `build`、`dns`，参数类型为 `okhttp3.Dns`；`d8.java` 明确 `implements Dns`。
- `artifacts/jadx_out/sources/kud/o1.java`：将 `new q1()` 放入 tiny 配置，并赋给 `rjc.f.f384045j`；`rjc.f.c()` 返回此对象。
- [补充反编译的 kud.q1](../artifacts/jadx/kud_q1.java)：`b()` 只返回包含 `xy-common-params` 的 Map，没有生成或注入 shield。该文件从原 APK 的 `classes14.dex` 单独反编译取得。

四个既有 hook 窗口交叉验证：

| 日志时间后缀 | register 的 y1.a / rjc.f.i 次数 | register 进入 XhsHttpInterceptor / Native.intercept | 全窗口 XhsHttpInterceptor / Native.intercept |
|---|---:|---:|---:|
| 101647 | 2 / 2 | 0 / 0 | 30 / 30 |
| 102011 | 3 / 3 | 0 / 0 | 30 / 30 |
| 102545 | 3 / 3 | 0 / 0 | 59 / 59 |
| 103544 | 2 / 2 | 0 / 0 | 43 / 43 |

共 10 次 register 均未命中 shield 入口，同一批日志中的 162 次其他调用正常命中，且没有 hook 安装错误。103544 窗口的 register 签名返回 Map 可见 `x-mini-gid/s1/sig/mua` 四个键。汇总见 [register-shield-audit.json](../artifacts/emu_out/gid/register-shield-audit.json)，原日志为 `harness/logs/xmini_entry_20261126_*.jsonl`。

边界：这些日志记录调用入口与签名结果，并非 register 最终出站 HTTP 头的完整抓包；结论由静态客户端构造、请求头提供者与动态调用路径共同支持。不能把它推广到所有版本、热补丁或所有 `as.xiaohongshu.com` 请求。另外，GLM 捕获的 749 B `SSL_write` 属于 `b-gtc.gepush.com`，不能用它证明 register 的请求头。

## 样本与可复现证据

- ELF：`artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so`，相对地址沿用已有文档。
- GLM hook：`early3.log`，PID 20814，libtiny 基址 `0x79b2e79000`。
- 请求、明文及同会话内存快照：`artifacts/emu_out/gid/glm_capture/`。
- 独立回归向量：[xmini_gid_vectors.json](../harness/fixtures/xmini_gid_vectors.json)，包含原始输入 JSON、metadata、key/IV、压缩数据、密文及完整请求。
- [test_xmini_gid.py](../harness/test_xmini_gid.py) 不依赖手机、网络、IDA 或临时目录。

```text
plaintext SHA-256:
aacfe4b215c5c738a0dd7f8f0cfbf5479f8f856973664d46186b77d3bcf619e1

request body SHA-256:
9a35acf4f1a1db29c43abe4f666ad947ef8c171e795f0f6a3b49910cb9da97d1
```

密钥验证时先核对 PID 和模块基址，再检查内存中公钥与请求 k 一致；使用该进程的 AES key/IV 重新加密采集明文，与 d 解码后的全部 848 字节一致。因此明文与 d 的关系有密码运算验证，不只是栈上地址相邻。

## Layer 1：外层 JSON → 请求体

最终结构是一个 JSON 对象，没有 mua 的点号分段，也不对整个外层再做 Base64：

```text
{
  a: SDK app id,
  c: native 数值状态,
  d: Layer 2 的密文编码,
  e: 调用方提供的补充对象（可选）, 
  g: 已缓存 gid（空时省略）, 
  k: 会话客户端公钥的小写 hex,
  p: 平台,
  s: 会话随机值的小写 hex,
  u: 已有 uniform_id（调用方提供）,
  v: SDK 版本
}
```

原生封包入口为 `sub_1C03CC(out, {data_ptr, size}, 1)`，外层序列化调用位于 register worker 的 `0x2AF248`，发送处理器调用位于 `0x2AFA4C → sub_1CB670`。

序列化规则在本样本中为按键排序、无缩进、无多余空格的 UTF-8 JSON；整数与字符串类型保持不变。Python `json_bytes()` 对本次 payload 和完整 body 均逐字节匹配。

`encode_register(metadata, payload, key, iv)` 保留调用方的 metadata 字段，只生成/替换 d，不修改传入 dict。这样可以复现已观察到的可选字段组合，不臆造它们的生成规则。

`encode_register_session(...)` 是此构建已观察字段的便利封装：e/u 参数为 None 时省略，g 为空时省略；e/u 的具体值仍需调用方提供。None 是 Python API 的“未提供”约定，不代表已经穷尽原生所有错误分支。

本次 e/g/u 都在 d 外部；单独修改它们不会改变 d，前提是 d 的采集明文没有同步变化。比如 gid 同时存在于 payload.x145 时，更新该明文当然会改变 d。

## Layer 2：密文 → d

```python
d = base64.urlsafe_b64encode(ciphertext).rstrip(b"=").decode("ascii")
```

位置：`sub_50E2DC`，加密包装调用它时使用 URL-safe、无 padding 模式。使用 `-`、`_`，不是标准 Base64 的 `+`、`/`；不插入换行，不做 URL 百分号转义。

本样本 `848 % 3 == 2`，标准带 padding 编码长 1132，去掉最后一个 `=` 后为 1131 字符。字段 d 不是 SHA-256、签名或附带独立 tag 的数据；当前恢复的这条路径是 CBC 密文编码。

## Layer 3：完整明文 → zlib → PKCS#7 → AES-CBC

`sub_1BFA48` 范围为 `[0x1BFA48,0x1BFDC4)`；公共封包器在 `0x1C5CE4` 调用它，X0 指向明文，X1 为实际字节长度。register 传入的是整个采集 JSON，不是部分设备 ID 的拼接。

| 阶段 | 输入 → 输出 | 原生位置 |
|---|---|---|
| 压缩 | JSON 字节 → zlib 流 | `sub_50BE00`，deflateInit_ 的 level=-1 |
| 填充 | zlib 流 → 16 字节块对齐 | `sub_50F26C`，块长 16 |
| AES 包装 | 对齐数据、key、IV → 密文 | `sub_510478` |
| AES key schedule | 16 字节 key → 轮密钥 | `sub_5DB850` |
| CBC | 按块加密 | `sub_5DBFD0` |
| 编码 | 密文 → d | `sub_50E2DC` |

压缩格式是包含头部和 Adler-32 尾部的 **zlib**，不是 gzip，也不是裸 DEFLATE。已有原生重放中只替换外部 zlib 服务，其余 padding/AES/Base64 指令保留，已对真实明文、空对象、中文和长字符串验证。register 新样本又用真实密文完成独立对拍。

设序列化明文为 P：

```text
Z = zlib.compress(P)                         // 839 B
n = 16 - (len(Z) mod 16)                    // 9
T = Z || byte(n) repeated n times           // 848 B

C[-1] = IV
C[i] = AES128_Encrypt(key, T[i] XOR C[i-1])
ciphertext = C[0] || ... || C[52]
```

长度恰好为 16 的倍数时，PKCS#7 仍会添加完整 16 字节块。复用的 `cbc_encrypt()` **内部已经填充**，调用它前不要再填充一次。

真实样本：

```text
key = 6fb724614f870449ca77581e47b8099e
IV  = 01a60435e94c12a001238b5dcec14663
```

实现的核心只有：

```python
cipher = cbc_encrypt(zlib.compress(json_bytes(payload)), key, iv)
d = base64.urlsafe_b64encode(cipher).rstrip(b"=").decode("ascii")
body = json_bytes({**metadata, "d": d})
```

若要求匹配任意捕获的原生字节，payload 应传 bytes：反序列化后重新生成 JSON 可能改变键顺序、浮点表示或转义方式。dict 输入对本次 22 字段样本已验证一致，不承诺所有 native 浮点格式都与 Python 相同。zlib 压缩输出也以已保存测试向量对拍为准，不能只比较解压后的语义。

## Layer 4：会话输入 → X25519 → AES key/IV

沿用 mua 已确认的同一套会话初始化，而非从 k/s/g 直接拼 AES key：

```text
s = random(64)
r = random(32)
k = X25519(r, basepoint=9)
shared = X25519(r, embedded_server_public)

AES key = shared[0:16]
AES IV  = shared[16:32]
```

内置对端公钥：

```text
c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637
```

- `sub_29ADC8` 等会话初始化路径先取 64 字节 s，再取 32 字节私钥材料。
- 随机读取包装 `sub_510E60`；X25519 包装 `sub_5E8E88`，核心 `sub_5E8F84`。
- s 保存在 `0x8D2B18`，客户端公钥保存在 `0x8D68F0`，shared 保存在 `0x8D68D0`，后 16 字节 `0x8D68E0` 即 IV。
- shared 与 AES 之间没有额外 SHA-256/HKDF。本请求中 k 是公钥，不是 AES key；s 是独立随机值，不是签名。
- 同一个初始化会话可以供 mua 与 register 使用，不在 encode 调用中重新抽取 key/IV。

实现复用 [xmini_mua.Session](../algorithm/xmini/mua.py) 与 [crypto/x25519.py](../algorithm/crypto/x25519.py)。`Session.create()` 支持正常生成新会话，测试时也可显式传入私钥与 s，验证原生确定性向量。

此次捕获没有原始临时私钥，因此重现这份旧请求时使用已观察的 public/shared/s 恢复 Session 状态。不能声称从公钥 k 反推出了私钥或共享密钥。新会话的完整派生则由此前的原生 X25519/会话初始化向量验证。

## 调用示例

重现保存的真实请求：

```python
import json
from pathlib import Path
from algorithm.xmini.gid import encode_register

v = json.loads(Path("harness/fixtures/xmini_gid_vectors.json").read_text())
body = encode_register(
    v["metadata"], v["payload_json"].encode(),
    bytes.fromhex(v["key"]), bytes.fromhex(v["iv"]),
)
assert body == v["request_json"].encode()
```

用调用方已有会话和真实采集输入封包：

```python
from algorithm.xmini.gid import encode_register_session

body = encode_register_session(
    session, collected_json_bytes, counter,
    extra=java_extra, gid=cached_gid, uniform_id=cached_uniform_id,
)
```

这里 `session`、采集结果及元数据均由调用方准备；函数返回 bytes，不发网络请求。它不会自动产生 e.tt、服务器 gid 或成功的设备证明。

## 验证与未决边界

```sh
.venv/bin/python -m unittest harness.test_xmini_gid harness.test_xmini_mua harness.test_xmini_s1
```

16 项测试通过。gid 的 4 项测试覆盖：完整 1834 字节请求、恢复会话及 dict 输入、共用加密函数的原生输出向量、会话材料和可选字段行为。完整样本测试同时检查压缩流、密文和 body SHA-256。

已完成的是请求数据加密与序列化。Android 采集 API、e 中的业务证明生成器、服务端 gid 计算规则仍各有独立边界。来源与字段清单参见 [register 输入](gid-register-input.md)、[采集位置](tiny-data-collection.md)、[gid 响应与缓存](x-mini-gid-source.md)。

## 完整样本字节

以下 hexdump 直接来自独立回归向量，偏移均从各阶段输入的第一个字节开始。AES 的输入是压缩流再追加九个 09；因此无需另存一份重复的填充 hexdump。最终 d 可由密文按 Layer 2 唯一恢复，完整请求保存在测试向量及 [原始请求 JSON](../artifacts/emu_out/gid/glm_capture/register-envelope.json)。

### 采集明文：1596 字节

SHA-256：`aacfe4b215c5c738a0dd7f8f0cfbf5479f8f856973664d46186b77d3bcf619e1`

```text
0000  7b 22 78 31 31 30 22 3a 22 38 65 33 31 31 62 66  {"x110":"8e311bf
0010  36 2d 35 62 64 63 2d 34 65 38 61 2d 62 36 38 61  6-5bdc-4e8a-b68a
0020  2d 64 61 39 65 64 66 30 66 30 36 39 22 2c 22 78  -da9edf0f069","x
0030  31 32 33 22 3a 22 44 61 6c 76 69 6b 2f 32 2e 31  123":"Dalvik/2.1
0040  2e 30 20 28 4c 69 6e 75 78 3b 20 55 3b 20 41 6e  .0 (Linux; U; An
0050  64 72 6f 69 64 20 31 33 3b 20 50 69 78 65 6c 20  droid 13; Pixel 
0060  34 20 42 75 69 6c 64 2f 54 50 31 41 2e 32 32 30  4 Build/TP1A.220
0070  36 32 34 2e 30 31 34 29 22 2c 22 78 31 32 38 22  624.014)","x128"
0080  3a 22 63 6f 6e 66 69 67 3a 20 62 2b 7a 68 2b 48  :"config: b+zh+H
0090  61 6e 73 2b 43 4e 2c 65 6e 2d 72 55 53 2d 6c 64  ans+CN,en-rUS-ld
00a0  6c 74 72 2d 73 77 33 39 32 64 70 2d 77 33 39 32  ltr-sw392dp-w392
00b0  64 70 2d 68 37 37 34 64 70 2d 6e 6f 72 6d 61 6c  dp-h774dp-normal
00c0  2d 6c 6f 6e 67 2d 6e 6f 74 72 6f 75 6e 64 2d 77  -long-notround-w
00d0  69 64 65 63 67 2d 68 69 67 68 64 72 2d 70 6f 72  idecg-highdr-por
00e0  74 2d 6e 6f 74 6e 69 67 68 74 2d 34 34 30 64 70  t-notnight-440dp
00f0  69 2d 66 69 6e 67 65 72 2d 6b 65 79 73 65 78 70  i-finger-keysexp
0100  6f 73 65 64 2d 6e 6f 6b 65 79 73 2d 6e 61 76 68  osed-nokeys-navh
0110  69 64 64 65 6e 2d 6e 6f 6e 61 76 2d 32 32 31 34  idden-nonav-2214
0120  78 31 30 38 30 2d 76 33 33 5c 6e 61 62 69 3a 20  x1080-v33\nabi: 
0130  61 72 6d 36 34 2d 76 38 61 2c 61 72 6d 65 61 62  arm64-v8a,armeab
0140  69 2d 76 37 61 2c 61 72 6d 65 61 62 69 5c 6e 22  i-v7a,armeabi\n"
0150  2c 22 78 31 33 37 22 3a 22 41 30 38 30 39 45 39  ,"x137":"A0809E9
0160  35 33 37 41 46 34 36 34 36 36 31 30 30 34 41 35  537AF464661004A5
0170  36 43 43 39 37 31 45 44 38 22 2c 22 78 31 34 35  6CC971ED8","x145
0180  22 3a 7b 22 63 6f 6d 2e 78 69 6e 67 69 6e 2e 78  ":{"com.xingin.x
0190  68 73 22 3a 22 37 66 34 65 39 32 62 66 38 64 35  hs":"7f4e92bf8d5
01a0  33 35 34 63 34 62 39 36 38 61 37 66 62 30 66 31  354c4b968a7fb0f1
01b0  61 30 63 31 34 37 32 30 63 66 66 34 39 34 37 33  a0c14720cff49473
01c0  35 39 63 39 65 37 37 39 34 31 32 36 37 22 7d 2c  59c9e77941267"},
01d0  22 78 31 36 35 22 3a 7b 22 31 22 3a 22 31 37 39  "x165":{"1":"179
01e0  35 36 38 33 37 30 35 36 32 38 39 34 37 31 34 34  5683705628947144
01f0  2d 39 36 2d 36 34 38 30 37 2d 30 30 30 30 66 64  -96-64807-0000fd
0200  32 37 30 30 30 30 30 30 30 30 2d 34 30 37 36 31  2700000000-40761
0210  35 30 38 30 30 22 2c 22 31 30 22 3a 22 31 37 39  50800","10":"179
0220  35 36 38 34 30 32 32 35 31 32 33 31 32 30 34 35  5684022512312045
0230  2d 32 31 33 30 32 36 32 2d 35 2d 30 30 30 30 30  -2130262-5-00000
0240  30 30 30 30 30 30 30 30 30 30 30 2d 31 36 39 31  00000000000-1691
0250  34 38 33 36 22 2c 22 31 31 22 3a 22 31 37 39 35  4836","11":"1795
0260  36 38 34 30 31 39 31 35 38 39 37 38 33 37 38 2d  684019158978378-
0270  32 30 38 34 35 30 38 2d 35 2d 30 30 30 30 30 30  2084508-5-000000
0280  30 30 30 30 30 30 30 30 30 30 2d 31 36 39 31 34  0000000000-16914
0290  38 33 36 22 2c 22 31 32 22 3a 22 31 32 33 30 37  836","12":"12307
02a0  36 38 30 30 30 30 30 30 30 30 30 30 30 30 2d 34  68000000000000-4
02b0  37 2d 36 34 37 37 35 2d 30 30 30 30 30 30 30 30  7-64775-00000000
02c0  30 30 30 30 30 30 30 30 2d 31 37 30 32 30 35 37  00000000-1702057
02d0  32 38 36 22 2c 22 32 22 3a 22 31 37 39 35 36 38  286","2":"179568
02e0  34 30 31 38 39 33 38 39 37 38 33 35 36 2d 32 31  4018938978356-21
02f0  32 30 34 30 32 2d 31 31 33 2d 30 30 30 30 30 30  20402-113-000000
0300  30 30 30 30 30 30 30 30 30 30 2d 31 36 39 31 34  0000000000-16914
0310  38 33 36 22 2c 22 34 22 3a 22 31 37 39 33 30 39  836","4":"179309
0320  33 35 31 30 38 30 35 37 33 33 36 31 34 2d 38 38  3510805733614-88
0330  32 2d 36 34 38 30 37 2d 30 30 30 30 66 64 32 37  2-64807-0000fd27
0340  30 30 30 30 30 30 30 30 2d 34 30 37 36 31 35 30  00000000-4076150
0350  38 30 30 22 2c 22 36 22 3a 22 31 37 39 35 36 37  800","6":"179567
0360  30 38 35 34 36 38 34 33 33 33 36 31 39 2d 33 31  0854684333619-31
0370  37 37 2d 36 34 38 30 37 2d 30 30 30 30 66 64 32  77-64807-0000fd2
0380  37 30 30 30 30 30 30 30 30 2d 34 30 37 36 31 35  700000000-407615
0390  30 38 30 30 22 2c 22 37 22 3a 22 34 32 31 30 32  0800","7":"42102
03a0  36 33 35 39 33 33 33 33 36 34 31 2d 32 31 37 32  63593333641-2172
03b0  38 2d 31 38 2d 30 30 30 30 30 30 30 30 30 30 30  8-18-00000000000
03c0  30 30 30 30 30 2d 31 36 39 31 34 38 33 36 22 2c  00000-16914836",
03d0  22 39 22 3a 22 34 32 31 30 32 36 33 35 38 36 36  "9":"42102635866
03e0  36 36 39 37 34 2d 32 31 36 30 37 2d 31 38 2d 30  66974-21607-18-0
03f0  30 30 30 30 30 30 30 30 30 30 30 30 30 30 30 2d  000000000000000-
0400  31 36 39 31 34 38 33 36 22 7d 2c 22 78 31 38 30  16914836"},"x180
0410  22 3a 22 62 35 33 63 66 38 36 30 2d 39 38 65 38  ":"b53cf860-98e8
0420  2d 34 63 38 39 2d 61 62 63 63 2d 66 34 38 34 35  -4c89-abcc-f4845
0430  34 62 30 62 33 61 38 22 2c 22 78 31 38 39 22 3a  4b0b3a8","x189":
0440  22 31 37 39 33 30 39 33 35 31 30 38 30 35 37 33  "179309351080573
0450  33 36 31 34 2d 38 38 32 2d 36 34 38 30 37 2d 30  3614-882-64807-0
0460  30 30 30 66 64 32 37 30 30 30 30 30 30 30 30 2d  000fd2700000000-
0470  34 30 37 36 31 35 30 38 30 30 22 2c 22 78 32 30  4076150800","x20
0480  22 3a 22 67 6f 6f 67 6c 65 22 2c 22 78 32 31 22  ":"google","x21"
0490  3a 22 61 72 6d 36 34 2d 76 38 61 2c 61 72 6d 65  :"arm64-v8a,arme
04a0  61 62 69 2d 76 37 61 2c 61 72 6d 65 61 62 69 22  abi-v7a,armeabi"
04b0  2c 22 78 32 33 31 22 3a 35 33 37 30 31 37 35 30  ,"x231":53701750
04c0  37 38 34 2c 22 78 32 33 32 22 3a 35 33 37 30 31  784,"x232":53701
04d0  37 35 30 37 38 34 2c 22 78 32 33 36 22 3a 39 38  750784,"x236":98
04e0  34 30 36 36 30 34 38 30 2c 22 78 32 33 37 22 3a  40660480,"x237":
04f0  39 38 34 30 36 36 30 34 38 30 2c 22 78 32 35 22  9840660480,"x25"
0500  3a 22 66 6c 61 6d 65 22 2c 22 78 34 36 22 3a 22  :"flame","x46":"
0510  63 33 62 38 37 31 62 35 36 34 33 34 36 66 64 33  c3b871b564346fd3
0520  22 2c 22 78 34 37 22 3a 22 64 66 64 37 63 35 66  ","x47":"dfd7c5f
0530  37 2d 38 64 30 36 2d 34 35 39 37 2d 38 62 37 36  7-8d06-4597-8b76
0540  2d 39 34 63 32 64 33 65 31 63 61 63 22 2c 22 78  -94c2d3e1cac","x
0550  34 39 22 3a 22 2f 64 61 74 61 2f 61 70 70 2f 7e  49":"/data/app/~
0560  7e 4e 68 49 41 6f 54 6a 6e 6e 5f 66 35 79 45 49  ~NhIAoTjnn_f5yEI
0570  34 44 73 6b 4a 44 41 3d 3d 2f 63 6f 6d 2e 78 69  4DskJDA==/com.xi
0580  6e 67 69 6e 2e 78 68 73 2d 75 5f 33 63 4b 6f 78  ngin.xhs-u_3cKox
0590  50 4a 74 6e 48 58 49 56 69 4d 34 44 4c 65 67 3d  PJtnHXIViM4DLeg=
05a0  3d 2f 62 61 73 65 2e 61 70 6b 22 2c 22 78 37 36  =/base.apk","x76
05b0  22 3a 38 2c 22 78 37 37 22 3a 22 66 6c 61 6d 65  ":8,"x77":"flame
05c0  22 2c 22 78 38 35 22 3a 22 31 62 33 33 36 62 62  ","x85":"1b336bb
05d0  64 38 63 66 61 61 64 64 30 35 65 65 36 31 33 33  d8cfaadd05ee6133
05e0  35 62 64 66 37 39 39 36 33 30 62 39 32 63 64 64  5bdf799630b92cdd
05f0  66 66 62 64 65 66 65 31 64 30 30 37 61 62 30 34  ffbdefe1d007ab04
0600  35 34 31 37 38 30 37 34 34 22 2c 22 78 38 36 22  541780744","x86"
0610  3a 22 34 42 44 33 44 42 31 30 38 43 45 30 38 42  :"4BD3DB108CE08B
0620  46 30 35 44 42 32 32 37 30 31 46 33 41 33 42 36  F05DB22701F3A3B6
0630  46 45 42 44 42 34 43 36 32 44 22 7d              FEBDB4C62D"}
```

### zlib 输出：839 字节

SHA-256：`35e95b3784e4fcc57c5462d68dd29b7234b0b42116b0a6d2a0a43674a178bdf9`

```text
0000  78 9c a5 54 df 6f 1b 37 0c fe 57 0c 3f 6d 48 64  x..T.o.7..W.?mHd
0010  93 12 f5 2b 41 1f 6c 9f 83 a6 eb 8a 00 6b 87 3d  ...+A.l......k.=
0020  14 28 a4 93 64 df e2 dc 19 b6 e3 ba 2b da bf 7d  .(..d.......+..}
0030  bc 4b 37 a4 dd 90 15 98 1e 2c 89 c7 8f fc c8 8f  .K7......,......
0040  f2 c7 f1 09 11 c6 17 63 97 15 62 2c 46 e8 98 6a  .......c..b,F..j
0050  41 d9 05 11 0d ff a4 e0 73 2a 50 c0 f8 f1 39 3b  A.......s*P...9;
0060  4b c5 ce 55 d8 1c 9b db a9 9c e0 04 46 3f bc 6c  K..U........F?.l
0070  da fb d3 e5 e8 cd e5 68 d6 a6 5d d7 a4 11 aa cb  .......h..].....
0080  d1 4d 73 ca 9b 11 8d e6 f7 cd 26 4d 5f df e0 6c  .Ms.......&M_..l
0090  22 25 18 49 13 40 fa f1 21 96 e3 58 75 d7 96 66  "%.I.@..!..Xu..f
00a0  75 31 8a 67 7f ac cf 9e 87 76 7f b6 78 75 9e 5b  u1.g.....v..xu.[
00b0  b1 7b f3 8b d8 a4 cd 61 27 f6 ef 95 97 69 2b be  .{.....a'....i+.
00c0  6c 6b 6b 89 b7 b6 db dd 85 8d d8 74 ed 8a cf 87  lkk........t....
00d0  5d 77 df 26 f1 be 49 b9 5e 89 75 b3 5a a7 9d d8  ]w.&..I.^.u.Z...
00e0  76 bb 43 ff ad e5 eb 41 10 41 da 36 a2 34 ed 2a  v.C....A.A.6.4.*
00f0  ef c4 6d fe b0 cf a7 6d b7 cf 89 5d fa 9b 68 c3  ..m....m...]..h.
0100  71 dd a4 c4 b9 db 8e cf 42 4a a4 13 82 03 71 54  q.......BJ....qT
0110  ea 6d 1b 62 73 31 0a bb 3b 43 e2 e8 c2 39 9f 32  .m.bs1..;C...9.2
0120  9b c4 d1 fe 7d 7e db 0e 65 29 cb 65 cd 18 e7 97  ....}~..e).e....
0130  5e 2b 3b bb 22 43 c6 20 00 cd b4 59 2c bc c5 65  ^+;."C. ...Y,..e
0140  e5 06 4f d2 e3 8b 8f dc 81 bb c9 89 59 35 ed e4  ..O.........Y5..
0150  b4 de 33 d6 16 ca 5e c6 e2 92 56 9a 6a 8a 9e 95  ..3...^...V.j...
0160  b0 25 42 c1 00 35 92 95 50 97 42 9e ac d2 be f6  .%B..5..P.B.....
0170  d9 5a 4f 28 8d 1d 7f ea 83 9a 21 28 72 1c b4 5e  .ZO(......!(r..^
0180  1b a7 2c 68 23 1d 7b 23 91 f0 46 18 72 60 05 f0  ..,h#.{#..F.r`..
0190  2a 49 5a f8 b2 04 81 35 a8 99 36 30 b7 61 26 1e  *IZ....5..60.a&.
01a0  f0 04 52 6a d6 1d 25 90 16 12 15 48 23 85 16 f0  ..Rj..%....H#...
01b0  cd 12 68 3c 92 53 a6 87 e3 23 38 7a d4 ce 5b 26  ..h<.S...#8z..[&
01c0  e2 84 04 47 9c e3 bf e0 b2 87 4b c5 8c dc 57 3e  ...G......K...W>
01d0  64 99 bd b5 ff 86 b6 20 41 5b e9 7a bc 7c 9c dd  d...... A[.z.|..
01e0  79 35 64 d7 86 c9 73 0d 20 05 a2 7a 32 3f 3d e0  y5d...s. ..z2?=.
01f0  15 78 a5 fb 01 d0 56 29 83 24 9c 93 df d5 3d f3  .x....V).$....=.
0200  57 7e 0b 4e 13 b3 50 3d de 0b 85 d6 7e 57 80 7e  W~.N..P=....~W.~
0210  82 48 22 77 9a 15 56 3d 9a 90 d9 73 79 02 dd 93  .H"w..V=...sy...
0220  d4 fd 23 a4 33 bc bc 25 46 1a 4e f9 24 72 18 1d  ..#.3..%F.N.$r..
0230  d7 ab 1e b5 aa 8b 33 20 bc cb 4e 50 ed bc 08 b1  ......3 ..NP....
0240  ae 45 21 96 8e 22 44 15 1e a6 d7 f9 ff d9 a6 93  .E!.."D.........
0250  ec f3 ad ba 6e b5 c9 c3 b5 9f 9a 27 5f d8 e0 a5  ....n......'_...
0260  d8 8d df 15 a0 d5 60 1d 0d 26 f9 4f 13 8b e0 59  ......`..&.O...Y
0270  7f 63 80 a9 0c 16 fb ad 85 5f ca b8 6c c2 dd 90  .c......._..l...
0280  9d 7a d5 6a 15 9d c5 a8 0d 29 32 25 a9 e1 43 af  .z.j.....)2%..C.
0290  46 2a c9 d6 ba 58 e1 12 18 41 da f3 29 5a 23 3c  F*...X...A..)Z#<
02a0  d5 32 a9 8c 75 a8 07 df be 27 d3 14 0e 61 1a b6  .2..u....'...a..
02b0  db e9 e7 cf af d6 d7 b3 ee f5 ef 6d fb ae e8 0f  ...........m....
02c0  cb 6b aa f6 b7 2f aa d9 b3 67 d3 af 5f bd b8 7f  .k.../...g.._...
02d0  a7 ea 9f ba d3 cd 8b 43 fb fc b7 eb 5f 9b 9f a9  .......C...._...
02e0  7a 99 57 ec 17 c3 3e 4f c2 f6 b6 8f 6e 99 a2 eb  z.W...>O....n...
02f0  77 fb 98 b8 eb cb c0 c8 bd 8f 31 b9 ba 84 90 12  w.........1.....
0300  e8 9c 0d 2a c5 ff e6 c5 7a 6f 14 44 2f eb 94 4a  ...*....zo.D/..J
0310  89 29 97 8c 09 c0 86 c8 0f 9a d0 b2 50 44 43 a0  .)..........PDC.
0320  be 03 34 af 54 35 67 39 17 4b 70 f3 2b d0 d5 5c  ..4.T5g9.Kp.+..\
0330  b2 80 78 a5 66 6a 6e ae 96 f3 6a 4e 0b 23 ab f1  ..x.fjn...jN.#..
0340  a7 3f 01 ca 94 8e ec                             .?.....
```

### AES 密文：848 字节

SHA-256：`ba8f8c5d9683ac8243ab0011d0dbdde49fb7eb2ca7572f091b91e349db987b5b`

```text
0000  7d 85 c3 2d 58 5f dc c4 42 56 ac 92 05 05 9f 08  }..-X_..BV......
0010  26 82 45 54 c5 35 30 7c ff 23 5a b9 c7 d0 a0 ab  &.ET.50|.#Z.....
0020  d1 82 b3 9b 8f 73 9b 03 b8 fd c7 48 dd 03 a4 90  .....s.....H....
0030  2a 01 f0 60 78 79 73 90 98 ec db f0 fd 58 46 5d  *..`xys......XF]
0040  ee b5 d5 90 73 3c 18 4c 70 9c 52 04 ad 67 9f 4e  ....s<.Lp.R..g.N
0050  25 c2 4a de 05 c6 30 0a 12 08 0d 4e bf 18 54 d3  %.J...0....N..T.
0060  7e 00 61 b8 92 0b d9 76 25 36 2b a2 3a 45 93 0d  ~.a....v%6+.:E..
0070  20 98 51 6d 4b e6 1f d9 9c 81 09 4b 14 9c 19 80   .QmK......K....
0080  45 27 4b 0b 89 24 07 3a 7e 8b 93 91 b9 1d 96 36  E'K..$.:~......6
0090  87 31 6f ca 7e e6 90 51 5a 8d 73 32 53 2c e1 7e  .1o.~..QZ.s2S,.~
00a0  dc a9 6b 1a cc 30 87 0a c9 f6 a0 59 33 1d 8b a0  ..k..0.....Y3...
00b0  76 fd 62 d7 4c 98 68 49 a1 fe 66 2b 49 94 e7 0a  v.b.L.hI..f+I...
00c0  6c a4 b8 e2 2e 80 d8 30 bf 64 22 13 84 01 5d 33  l......0.d"...]3
00d0  43 26 b8 77 9d d2 f7 d7 82 88 17 d6 89 d2 e7 5f  C&.w..........._
00e0  44 23 c8 c3 08 a0 c4 b3 4d 8c 79 ee 37 9c 82 c4  D#......M.y.7...
00f0  7c fd 4b 42 24 09 e2 b7 14 b0 d4 3a 26 1d 10 dd  |.KB$......:&...
0100  70 af 99 9c 69 f9 b8 84 83 d2 9a ac 34 91 aa 79  p...i.......4..y
0110  db b7 e4 da e0 70 ef e9 5c f4 aa 28 8b 6e ec a0  .....p..\..(.n..
0120  ec f1 e8 6d 5a 7c 1c e2 90 47 91 2a 96 c6 5e 01  ...mZ|...G.*..^.
0130  af bb a9 1b ef 1e 76 c3 28 6e f5 a0 e3 72 e6 f9  ......v.(n...r..
0140  5c 37 60 e1 1c 36 14 01 c3 2d 27 be b1 49 1f 88  \7`..6...-'..I..
0150  5c 2e 03 b9 d6 91 ce 31 c1 6f 88 e5 a2 99 88 48  \......1.o.....H
0160  e7 4c 8b 5c d1 55 91 e0 68 22 95 0f 15 b2 57 d5  .L.\.U..h"....W.
0170  00 9d 53 31 21 83 b6 2d 2d f7 4e 74 2e 02 77 3a  ..S1!..--.Nt..w:
0180  b6 32 c8 ef 7d 09 f8 95 32 53 11 fc 2f 0e d9 8c  .2..}...2S../...
0190  78 ad a2 ae ee c6 1e f9 d8 3e 1d ed 21 d7 30 92  x........>..!.0.
01a0  f3 12 f3 b5 a9 23 c9 b6 e6 fe e0 e7 17 06 d6 86  .....#..........
01b0  eb 18 67 2d ac a6 b1 8e 4e 81 19 28 fd 6d c8 e0  ..g-....N..(.m..
01c0  cf ee 1f 15 91 19 bc 65 62 f0 44 98 bb 7e 10 17  .......eb.D..~..
01d0  01 5e 57 32 e3 4c 50 1c c5 7a e7 5e 14 0c 67 f7  .^W2.LP..z.^..g.
01e0  50 26 e7 91 c9 da 9d 99 17 c6 5c fe c1 f9 65 33  P&........\...e3
01f0  59 ac df 03 59 73 0a 86 9d b7 a5 b2 a9 ea ae 4c  Y...Ys.........L
0200  82 e6 66 fa 4c 53 37 01 11 d6 3e 1a 3d b9 69 2a  ..f.LS7...>.=.i*
0210  b0 ee 1d 03 a2 7a fe 57 af 65 96 7d 8b a3 03 8f  .....z.W.e.}....
0220  70 32 f9 da 32 12 48 f3 3c cc b1 6e 33 9d 41 d9  p2..2.H.<..n3.A.
0230  84 6a 39 11 85 7d b3 ba 54 cd 0d 53 7c 0a a2 55  .j9..}..T..S|..U
0240  0e 60 a9 8c b6 4d 1f ae d7 b4 5c 7b 64 28 fd 17  .`...M....\{d(..
0250  b0 d4 71 b3 04 b5 24 72 54 93 68 c5 94 7b e5 6c  ..q...$rT.h..{.l
0260  b6 3c 01 d3 14 63 b6 1f a3 76 5a d8 de bc 4a 29  .<...c...vZ...J)
0270  6b 2e dd 46 a0 1e 3f 78 95 b3 60 dd ce 82 37 33  k..F..?x..`...73
0280  79 64 69 c9 42 e9 c1 83 87 ef 20 cf 50 bc 19 92  ydi.B..... .P...
0290  e8 04 37 af 7b 43 68 e4 23 ee 10 14 a4 65 6f 70  ..7.{Ch.#....eop
02a0  a0 31 34 39 38 12 ef 57 d9 e2 08 cf e2 fa 71 87  .1498..W......q.
02b0  2a ec f5 f5 38 fa d1 e0 04 ea 74 8c 9c 6b c9 42  *...8.....t..k.B
02c0  9b 94 aa 39 74 37 b1 15 87 04 b5 a8 47 1b be 21  ...9t7......G..!
02d0  a4 af 6b bb 75 ec bb fa 45 b7 7f 76 9b dc bd ae  ..k.u...E..v....
02e0  17 2e c7 82 84 53 f2 53 b1 99 09 79 8a c2 9c 63  .....S.S...y...c
02f0  88 c4 fb cf c1 96 ff a2 c7 3e fa 6a 6d b4 0f 91  .........>.jm...
0300  67 6d 40 a6 19 1b 10 7b 64 a2 f3 1f 35 63 36 57  gm@....{d...5c6W
0310  3a 1b 19 2b 7d da 85 4e 74 22 29 0f 6e 7a 0a 06  :..+}..Nt").nz..
0320  2e a6 2f 91 23 8b e1 0c e5 e3 34 41 34 8a e8 43  ../.#.....4A4..C
0330  05 6e 45 2e ba 6c e2 1a c1 31 69 1d 6f 8c be d4  .nE..l...1i.o...
0340  48 8b 8c b1 7e d2 70 32 90 72 50 0a b0 1e 4d 1a  H...~.p2.rP...M.
```
