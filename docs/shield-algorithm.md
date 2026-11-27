# shield 算法还原与 Python 实现

当前已闭合 **libxyass.so / App 9.54.0 / mode 4 / 64 字节 HMAC key** 的计算链：精确签名输入 → 自定义 MD5 压缩上的 HMAC → 载荷序列化 → 标准 RC4 → 插入封装字节 → 标准 Base64 → `XY`。Python 与原始 trace 的最终 header 逐字节一致；摘要另经原始 ELF 随机输入和边界输入验证。

实现入口：[algorithm/shield/envelope.py](../algorithm/shield/envelope.py)，摘要：[shield/digest.py](../algorithm/shield/digest.py)，轮参数：[shield/tables.json](../algorithm/shield/tables.json)。存储解包实现在 [shield/storage.py](../algorithm/shield/storage.py)，完整调用示例见 [初始化分析](shield-initialization.md#完整调用与复现)。这些代码只用 Python 标准库，不需要手机、IDA、Unicorn 或网络；Unicorn 仅用于独立验证。

## 证据与适用范围

- 原始 ELF：`artifacts/jadx_out/resources/lib/arm64-v8a/libxyass.so`，SHA-256 `11d3a8fcb53ae79efea71324a7754da6c7d7a45b2a027da0688f65fea44feb73`。
- 指令 trace：`artifacts/emu_out/xyass/trace/qbdi_20261126_181323_libxyass.so+0x6887c_1.txt`，346959 行，SHA-256 `32e0f4e952cc8737e640fecf05669ed76d84129b36e024729277062a279f134b`。下文 L 行号均指此文件。
- 完整输入和输出：[reference.json](../algorithm/tests/fixtures/shield/reference.json)；额外 48 个不同请求的 header：[headers.json](../algorithm/tests/fixtures/shield/headers.json)，来自 `artifacts/emu_out/xyass/recon3.log`。
- trace-mcp 数据库在 `artifacts/qtrace/trace_mcp/trace_mcp/trace.duckdb`，trace ID `3faaa736-258d-49ae-a5a8-0f781970ae01`。该次导入的 module 字段被标为 libtiny，不能据此判断跨库调用；本文偏移均属于上述 libxyass。

实现要求调用方提供已有的 64 字节 HMAC key 和准确的 message 字节。初始化来源已补充确认：`Native.initialize("main")` 读取 `s.xml/main_hmac`，以设备 ID 为另一个输入，恢复该 key，见 [初始化分析](shield-initialization.md)。当前 Python 参数 `ssk64` 沿用旧命名；新增 `shield_from_xml` 已接入纯 Python 存储解包，支持从 s.xml 到最终 header 的完整离线流程。当前实证覆盖 mode 4；库中其他 mode 的常量表不能自动视为同一种摘要。请求拼装的完整证据是一条 homefeed GET，其他请求类型尤其 POST/multipart 的 body 处理尚未做端到端验证。直接传入已确认的签名 message，可使用已验证的计算核心。

## 输入层：被签名的不是整条 URL

`message` 的完整 3091 字节在 L41264 的 `JNI GetByteArrayElements` 可见，已经提取为 [message.bin](../algorithm/tests/fixtures/shield/message.bin)。其 SHA-256 为 `c3db142077294ab1f62e28fea82b2e8c10c9b16f733b789f92b4e812d80fc9a4`。

完整、无省略的输入 hexdump 在 [message.hex.txt](../algorithm/tests/fixtures/shield/message.hex.txt)，按字段拆分的完整原文在 [message-parts.json](../algorithm/tests/fixtures/shield/message-parts.json)。没有 `/tmp` 文件依赖。

| 拼接项 | 起始偏移，十进制 | 长度 | 本例内容或含义 |
|---|---:|---:|---|
| path | 0 | 20 | `/api/sns/v6/homefeed` |
| encoded query | 20 | 2211 | `oid=homefeed_recommend&…&enable_location_permission=false`，完整值见 fixture |
| xy-business-params 的值 | 2231 | 32 | `preferred_content_language=zh_cn` |
| xy-common-params 的值 | 2263 | 684 | `fid=&gid=…`，含 sid、设备属性、build、did 等 |
| xy-direction 的值 | 2947 | 2 | `14` |
| xy-live-net-bandwidth 的值 | 2949 | 9 | `1514640.0` |
| xy-live-net-networktype 的值 | 2958 | 43 | `LowSpeed-MiddleLatency-LowLoss-MiddleStable` |
| xy-platform-info 的值 | 3001 | 76 | `platform=android&build=9540805&deviceId=2261a27b-6e87-4e47-abb9-4d3d5b03bcfc` |
| xy-scene 的值 | 3077 | 14 | `fs=0&point=601` |

上述字节直接连接，path 与 query 之间**没有 `?`**，字段之间没有额外分隔符，也没有 header 名、冒号、host、scheme 或 HTTP method。本例七个 header 值的次序与名称字典序一致，不据此臆造所有 header 的通用筛选规则。

2026-11-27 更正：此前将 `14` 误并进带宽值，写成 `141514640.0`，使请求拼装器漏签 `xy-direction`。原始 message.bin 和摘要算法没有错误，错误在字段边界标注。当前 App 新样本在 `libxyass+0x86b98` 直接捕获到 2944 字节消息，尾部为 `…did=<值>` + `14` + `4625092.0` + networktype + platform + scene。修正拼装后与 native 消息及最终 shield 完整一致；仅漏签 `14` 的联网对照为 406，正确签名及 Python 重算均为 200。证据与命令见 [homefeed 当前对照](api-homefeed-search-recon.md#当前真实请求与单变量对照)。

因此不能把 URL 重新排序、URL decode、重新编码 JSON，或者把全部 HTTP headers 一并加入。`x-mini-gid` 等 header 被遍历到，不等于其值直接进入摘要；本例 gid 通过 `xy-common-params` 中的 `gid=` 间接进入。`x-mini-s1/sig/mua` 的独立 header 值没有出现在这份 3091 字节输入中。

## 摘要层：HMAC 与自定义 MD5 压缩

令 `H'` 为 mode 4 使用的自定义 hash，`K` 为 64 字节 native HMAC key：

```text
inner  = H'((K xor 0x36) || message)
digest = H'((K xor 0x5c) || inner)
```

`H'` 每块 64 字节，状态 16 字节，64 轮。它不是 `hashlib.md5`，也不是 SHA-256。完整轮公式、常量解释和 native 函数边界见 [摘要层文档](x-mini-shield-layer2.md)。

本次 HMAC key 来自调用前已有的缓存结构 `0x7acf3a2390 + 0x10`，L30049–30058 读出后，经 L31602 的 64 字节 memcpy 传入；L31970–31978 可再次观测这 64 字节。该 key 现已从 `s.xml/main_hmac` 与 device_id 独立恢复并逐字节对拍。fixture 保存的是该次离线测试 key，不能把它当成所有设备的固定 key。

```text
inner 输入字节数 = 64 + 3091 = 3155
inner padding 的 LE64 bit length = 25240 = 0x6298
outer 输入字节数 = 64 + 16 = 80
outer padding 的 LE64 bit length = 640 = 0x280
最终 digest = 18 dd 20 55 6c da ed ed 6d ce a5 e3 9e 40 b1 e3
```

本例总压缩次数为 52：inner 50 块，outer 2 块。native 为 pad 分配 128 字节工作区，但描述符 `0xb7bc8 + 0x30` 的实际 block size 为 `0x40`，只喂 64 字节是这个 hash 的正常块大小行为；不能将工作区容量解释为“128 字节 HMAC 丢掉后半块”。

## 序列化层：88 字节明文

完整函数 FDE 范围为 `[0x7c59c, 0x806a8)`，包含序列化、RC4 和 Base64 路径。IDA 看到的 `sub_7F7B4` 等名字只是其中的混淆代码块，不能当作完整函数 ABI。整数附加字段 helper 从 `0x80704` 进入，按 tag、长度、LE64 追加。

| 明文偏移 | 长度 | 值 | 来源与解释 |
|---|---:|---|---|
| 0x00 | 4 | `01 af fa ec` | LE32 app_id `0xECFAAF01`；global `0xbf460`，L330107 读出 |
| 0x04 | 1 | `04` | 本次 mode/key 类型标记；L330111–330113 从签名上下文读入 W3 |
| 0x05 | 1 | `06` | flags，见下方公式 |
| 0x06 | 1 | `07` | build 字节长度 |
| 0x07 | 7 | `9540805` | native 字符串对象 `0xbf2a8`，本例字符从 `0xbf2a9` 起 |
| 0x0e | 1 | `24` | device_id 长度 36 |
| 0x0f | 36 | `2261a27b-6e87-4e47-abb9-4d3d5b03bcfc` | native 字符串对象 `0xbf290` 引用的数据 |
| 0x33 | 1 | `10` | digest 长度 16 |
| 0x34 | 16 | `18dd20556cdaeded6dcea5e39e40b1e3` | 原始摘要字节，没有 hex 编码 |
| 0x44 | 2 | `07 08` | tag 7，长度 8 |
| 0x46 | 8 | `66 7c 58 17 a2 01 00 00` | 本机 wall-clock 毫秒 `1795688004710` |
| 0x4e | 2 | `08 08` | tag 8，长度 8 |
| 0x50 | 8 | `b4 f2 0d 00 00 00 00 00` | 时间校正值 `914100` ms |

L330800–330825 / PC `0x7f1b0..0x7f1f4` 给出：

```text
flags = (1 + (mode != 0)) | ((caller_flag & 3) << 2)
mode = 4, caller_flag = 1  =>  flags = 6
```

`06` 不是字段数或 build 的 tag。Python 的 `pack_payload` 明确实现这个已验证的 mode=4、caller_flag=1 分支。

时间来源也已闭合：L332012 调用 `.gettimeofday`（PLT `0xb1200`），随后 `0x7e008..0x7e014` 将 `tv_usec / 1000` 加到 `tv_sec * 1000`。这里没有将校正值加进该字段。另一个值从 global `0xbab00` 读取（L332004），由 JNI `setTimeOffsetMillis` 在 `0x77be0` 写入、`getTimeOffsetMillis` 在 `0x78a50` 读出。因此它不是 uptime，也不是随机 nonce。Python 参数 `timestamp_ms` 与 `time_offset_ms` 必须分开传。

完整明文：

```text
01affaec040607393534303830352432323631613237622d366538372d346534372d
616262392d3464336435623033626366631018dd20556cdaeded6dcea5e39e40b1e3
0708667c5817a20100000808b4f20d0000000000
```

## 加密层：标准 RC4，固定 72 字节 key

KSA 从 `0x7ef0c` 附近的代码块执行；L334106 / PC `0x7ef8c` 解析到 key 地址 `0x79bd31fe6c`，即 ELF VA `0x1fe6c`，长度 72。此 key 可直接从原始 ELF 取出；它与上面的会话 SSK 是两把不同的 key。

```text
e98086e59091e8bf9de6b395efbc8ce58db3e588bbe5819ce6ada2efbc81
5265766572736520656e67696e656572696e6720697320696c6c6567616c2e20
4365617365206e6f7721
```

算法是标准 RC4：初始化 `S=range(256)`，KSA 做 256 次交换；每次调用从 `i=j=0` 开始 PRGA，直接异或全部明文，没有 drop-N。native 的 S 元素占 32 位，Python 用 0–255 整数列表即可，结果相同。

L338880–341010 从 `0x7adf8008e0` 读取明文，向 `0x7acf475c80` 写出 88 字节密文。Python 完整对拍结果：

```text
8dfe55699e8aa6d7a448959cf9644d03f68a56d1aa9dc359c3e366b17287dd7bc0a1
fc182433df85cdc55d71ae1f87b5288c4dfe590a92877056f00d4f6d06283b9e492e
4f4bf96b5003de94aafa528ec4128e149c508d00
```

此前把 KSA 的四次展开 ×64 组误记成独立校验/累加算法，这里予以纠正。

## 输出层：插入两个字节，再 Base64

```text
C = RC4(fixed_key, payload)
envelope = C[:2] || 00 07 || C[2:]
shield = "XY" || Base64_standard(envelope)
```

`8d fe` 是密文的前两个字节，不是明文 magic。`00 07` 是加密后插入的常量字节，不参与 RC4，也不能解密时保留在密文中。L341081 起写入临时结构，PC `0x7fb90` 装载 7、`0x7fbbc` 写 0、`0x7fbc4` 写 LE16 7，`0x801cc..0x801e0` 从相应位置取 **2** 字节追加，实际得到 `00 07`。它的协议语义尚未证实，代码按已确认的字节处理。

88 字节密文插入 2 字节得到 90 字节，标准 Base64 后 120 字符，加 `XY` 得到 122 字符。本例最终结果，与 L344698 `NewStringUTF` 完全一致：

```text
XYjf4AB1Vpnoqm16RIlZz5ZE0D9opW0aqdw1nD42axcofde8Ch/BgkM9+FzcVdca4fh7UojE3+WQqSh3BW8A1PbQYoO55JLk9L+WtQA96UqvpSjsQSjhScUI0A
```

额外 48 个不同 header 均能用同一 key 解密为同结构并重新封装回原值。变化包括 digest 和 wall-clock；这一批 time_offset 是 913981，与指令 trace 的 914100 不同。它们验证了封装及字段结构，但未抓全各自 SSK/message，不能冒充 48 次独立摘要对拍。

## 使用与验证

在仓库根目录：

```python
import json
from pathlib import Path
from algorithm.shield import shield, decode_payload

fixture = Path('algorithm/tests/fixtures/shield')
r = json.loads((fixture / 'reference.json').read_text())
value = shield(
    bytes.fromhex(r['ssk_hex']),
    (fixture / 'message.bin').read_bytes(),
    build=r['build'], device_id=r['device_id'], app_id=r['app_id'],
    timestamp_ms=r['timestamp_ms'], time_offset_ms=r['time_offset_ms'],
)
assert value == r['shield']
assert decode_payload(value).hex() == r['payload_hex']
```

```sh
python3 -m unittest algorithm.tests.test_shield
python3 -m unittest algorithm.tests.test_shield
.venv/bin/python artifacts/scripts/extract_shield_fixture.py
.venv/bin/python artifacts/scripts/verify_shield_native.py
```

验证分为两种独立证据：

- 原始 trace：精确 message、SSK、digest、88 字节 plaintext、88 字节 ciphertext 和最终字符串全部逐字节对拍。
- 原始 ELF：用 native `0x86db8` 初始化，`0x87148` 压缩、`0x86b98` update、`0x86c9c` finalize。128 组随机 block 和随机四字状态全部一致；19 种长度 `0,1,15,16,55,56,57,63,64,65,119,120,127,128,129,255,256,3091,4096` 的完整双 hash 结果全部一致，包含分段 update 和双 padding block。没有向 ELF 注入 Python 的常量或中间结果。

native 报告：[shield-native-verification.json](../artifacts/emu_out/xyass/shield-native-verification.json)。这是本地算法等价验证，没有发送生成的请求，也没有据此宣称服务器验签成功。
