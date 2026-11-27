# shield 初始化与 s.xml/main_hmac

已经通过设备实际调用与原始 ELF 离线执行确认：当前 libxyass 的 `Native.initialize("main")` 读取 **`/data/user/0/com.xingin.xhs/shared_prefs/s.xml` 中的 `main_hmac`**，以设备 ID 作为另一个输入，经 native 解包得到 mode 4 的 64 字节 HMAC key。这把 key 与此前 shield 指令 trace 中参与摘要的 key 完全相同。

从已有 XML 到 shield 的纯 Python 流程已经实现，见本文后半部分。此前实现只覆盖取得 key 后的计算链；`ssk64` 是当时沿用的接口参数名，不能据此认定当前 key 一定来自 `updateCachedSsk`。读取端已经证明为 `main_hmac` 初始化路径；写入端现已定位为 `Native.intercept` 的 406 响应处理分支，读取响应头 `xy-ter-str` 后保存。

**2026-11-27 补充验证：无缓存时存在明确的 mode-0 首次请求状态；原始 native 能在收到 `406 + xy-ter-str` 后装载 mode-4 key，并在同一次拦截调用中重新签名、重试原 URL。** 因此该分支具备初始化握手的作用，不能仅表述为“已有签名出错后的补救”。目前没有找到必须先调用的独立取密钥 URL；这也不等于已经排除 App 上层主动预热某个业务接口。实验与边界见下文。

## 已验证的初始化链

```text
Native.initialize("main")                         libxyass + 0x762dc
  → Context.getSharedPreferences("s", 0)
  → SharedPreferences.getString("main_hmac", …)
  → 读取 128 字符的存储文本
  → sub_75484(JNIEnv, stored_string, context)
       Base64 解码为 96 字节 blob
       调用 0x85f94(blob, 96, device_id_utf8, 36, &result)
  → 返回 mode 4 的 HMAC 对象
  → context + 0x30 保存对象指针
  → 对象 + 0x10 起为 64 字节 key
  → 后续 shield_digest(key, message)
```

运行时上下文还可看到偏移 0 的字符串 `main`，偏移 `0x18` 的字符串 `main_hmac`。这与 token 对应的存储键关系一致；当前实测 token 为 `main`，没有用其他 token 修改或创建存储。

| 项目 | 实测结果 |
|---|---|
| SharedPreferences 文件名 | `s`，MODE_PRIVATE=0 |
| 字段 | `main_hmac` |
| XML 文本长度 | 128 字符 |
| Base64 解码长度 | 96 字节 |
| native 解包入口 | `0x85f94` |
| 第二份输入 | 当前 `device_id` 的 UTF-8 字节，本例 36 字节 |
| native 返回 | 1，执行成功 |
| 结果对象 mode | 4 |
| 结果 key 长度 | 64 字节 |
| key SHA-256 | `c98810fd91277e17eedcd0c3a1700fa668d1523c0aca41476215bb66d1c85f4e` |
| 与旧 shield trace key 比较 | 64 字节全部相同 |

因此 `main_hmac` 既不是直接拼到请求 message 的另一个字段，也不是最终 shield 外层的 72 字节固定 RC4 key。它是**初始化阶段用于恢复内部 HMAC key 的存储值**。不能直接把 XML 文本、96 字节 Base64 解码结果或 UUID 当成 `shield_digest` 的 64 字节参数。

## 运行时证据

本轮使用已有 Frida 16.6.5 连接，attach 到正在运行的 `com.xingin.xhs`，只初始化并销毁一个临时 `main` native context，没有调用请求拦截器或发送测试 HTTP 请求。

脚本：[hook_shield_init.js](../artifacts/scripts/hook_shield_init.js)、[run_shield_init_probe.py](../artifacts/scripts/run_shield_init_probe.py)。成功运行日志：[probe.jsonl](../artifacts/emu_out/xyass/init/probe.jsonl)。关键事件：

```text
pref_open:  name=s, mode=0
pref_read:  key=main_hmac, length=128
            stack: SharedPreferencesImpl.getString → Native.initialize
unwrap_enter: input_len=96, binding input length=36
unwrap_leave: result=1
context_pointer: offset=48 (0x30)
done: 临时 context 已销毁
```

日志中 `unwrap_enter.key_hex` 是 hook 对第三参数的临时字段名，实际只确认它是设备 ID 输入，不能将该名字解释成“UUID 直接就是某种分组密码的密钥”。

设备提取的 libxyass 与此前原始 ELF SHA-256 相同：`11d3a8fcb53ae79efea71324a7754da6c7d7a45b2a027da0688f65fea44feb73`。因此偏移与此前计算层能够直接关联。运行结束进程仍然存活。

## 独立离线复现

为了排除“读取后其实仍使用旧进程缓存”的情况，另在新建的 Unicorn 实例中加载原始 ELF，直接执行 `0x85f94`。只输入从设备保存的 XML blob 和 fixture 对应的 device_id；没有注入运行时结果对象或旧的 64 字节 key。

```sh
.venv/bin/python artifacts/scripts/verify_shield_init.py
```

脚本：[verify_shield_init.py](../artifacts/scripts/verify_shield_init.py)。结果：[verification.json](../artifacts/emu_out/xyass/init/verification.json)。native 正常返回，mode=4，key 与此前 [reference.json](../algorithm/tests/fixtures/shield/reference.json) 中 `ssk_hex` 相同；没有未实现的导入调用或模拟异常。

这证明存储值和 device_id 足以通过当前 native 解包路径得到该 key。进一步恢复出的纯 Python 算法和边界验证见下文；这层不使用 shield 输出层的 RC4。

## 与其他初始化来源的区分

当前设备存在 `s.xml`，本轮查询的 `ssk.xml` 不存在。本地 `artifacts/jadx_out/sources/com/xingin/shield/http/Shield.java` 另有 `ssk` SharedPreferences、`_ssk` 和 `_sid_ssk_v3` 的 Java 逻辑；该静态实现不能取代这次对目标进程的直接观测。JNI 方法的存在也不能证明当前 mode-4 key 由 `updateCachedSsk` 装入。

`Native.initializeNative()` 负责库级初始化；`Native.initialize(token)` 创建/装载 token 对应签名 context。字段缺失和空字符串的行为现已验证，见下一节；损坏记录、设备 ID 改变时的完整行为仍未验证。响应触发的写回路径现已确认；当前设备这份 mode-4 缓存首次落盘的具体请求未留有直接记录。

`algorithm/shield/envelope.py` 的计算核心无需改公式；新增 `shield_from_xml` 已负责读取和解包存储值，再调用原有计算核心。

## 空缓存初始化与是否存在专门接口

这里需要区分“本地初始化方法”和“独立网络初始化接口”。前者已找到；在已检查的 Java 初始化链和 native token 初始化执行中，尚未找到后者。

### Java 初始化入口

从与目标 ELF SHA-256 一致的 `artifacts/小红书.apk` 提取 `classes10.dex`，单独恢复此前输出目录中缺失的 `XhsHttpInterceptor`：

```text
kud.o1.q(Application)
  → Shield.h(context, deviceId, appId, …)
      → 配置存储 provider、ContextHolder 的 context/deviceId/appId/logger
      → Shield.i(loader)，加载 xyass
XhsHttpInterceptor 初始化
  → ensureInitializedNative() → Native.initializeNative()
  → ensureInitializedToken()  → Native.initialize(token)
每次 intercept(chain)
  → ensureInitializedToken()
  → 另外恢复 account SSK、时间偏移（如配置启用）
  → Native.intercept(chain, cPtr)
```

恢复代码：[XhsHttpInterceptor.java](../artifacts/emu_out/xyass/bootstrap/XhsHttpInterceptor.java)、[Shield.java](../artifacts/emu_out/xyass/bootstrap/Shield.java)。这些方法没有构造取密钥 URL 或主动发送 HTTP；`main_hmac` 的网络入口在传入的 `chain` 上。该静态结论以未被 PatchProxy 替换的方法体为范围，不能据此排除其他上层业务或热补丁。

IDA 对缓存 JNI 方法 ID 的交叉引用另存于 [writer-xrefs.json](../artifacts/emu_out/xyass/bootstrap/writer-xrefs.json)：`Editor.putString` 的全局 `0xbf3f0` 除库初始化中的方法 ID 缓存外，已识别业务引用集中在响应处理区 `0x74b50/0x74b54`；`edit/commit` 也对应同一处理链。这支持已定位写入者，但不把静态 xref 当作排除所有间接别名的完整证明。

### 原始 native 的隔离实验

脚本：[probe_shield_bootstrap.js](../artifacts/scripts/probe_shield_bootstrap.js)、[run_shield_bootstrap_probe.py](../artifacts/scripts/run_shield_bootstrap_probe.py)。原始日志：[probe.jsonl](../artifacts/emu_out/xyass/bootstrap/probe.jsonl)；断言报告：[verification.json](../artifacts/emu_out/xyass/bootstrap/verification.json)。

在已初始化的 App 中，每个用例创建并销毁独立的 `Native.initialize("main")` context。仅在执行线程和临时用例范围内改变 `main_hmac` 读取结果；真实文件不删除。缺失用例返回 native 传入的默认值，实测为 `""`。请求交给本地 `Interceptor.Chain` 桩，HTTP 状态与头由桩提供，不发送到服务器。

| 用例 | initialize 后 `context+0x30` | 首个 shield | 返回响应与后续行为 |
|---|---|---|---|
| 读取真实缓存 | 非空，mode 4 | mode 4，正常摘要 | 桩返回 200，context 保持 mode 4 |
| 模拟字段不存在 | NULL | mode 0，摘要 16 字节全零 | 桩返回 200，无重试，context 仍为空 |
| 模拟字段为空字符串 | NULL | mode 0，摘要 16 字节全零 | 桩返回 200，无重试，context 仍为空 |
| 模拟缺失后收到密钥响应 | 初始 NULL | mode 0，摘要全零 | 首次桩返回 406；装载 key；同次 intercept 第二次 proceed 为 mode 4；最终返回桩的 200 |

无缓存时仍产生 `XY…` 外层，仍携带 App/build/device/timestamp 等字段；并非省略 shield。对本例解包结果，偏移 4 的 mode 字节由 `00` 变为 `04`，偏移 5 的控制字节由 `05` 变为 `06`，16 字节摘要由全零变为与缓存对照用例相同的正常摘要。

challenge 用例的 `xy-ter-str` 使用该进程当时的真实缓存值，以确保设备绑定和 mode 4 有效。只模拟服务端响应，不声称这是本次服务器新下发的值。`putString("main_hmac", value)` 与 `commit()` 在当前线程被桩接收，真实 Editor 未执行写入；native 解包与内存更新则照常执行。前后真实 `s.xml` 的 SHA-256 一致，见 [storage-check.json](../artifacts/emu_out/xyass/bootstrap/storage-check.json)。

观测到的调用顺序为：

```text
initialize(main) → getString(main_hmac, "") → 空 key context
intercept(业务请求)
  → proceed(原 URL, mode-0 shield / 零摘要)
  ← 406 + xy-ter-str
  → putString(main_hmac, 原始响应头)
  → commit()
  → 0x75484 → 0x85f94 → context 装载 mode-4 对象
  → proceed(相同 URL, 新计算的 mode-4 shield)
  ← 200
intercept 返回第二次响应
```

验证命令（使用项目环境导入 algorithm）：

```sh
python3 artifacts/scripts/run_shield_bootstrap_probe.py
PYTHONPATH=. .venv/bin/python artifacts/scripts/verify_shield_bootstrap.py
```

### 能得出的结论与剩余边界

当前证据支持 **“无 key 的初始请求 → 406 携带密钥 → 保存并自动重试”是 SDK 明确实现的初始化路径**。HTTP 406 在这条路径中承担挑战响应的作用，不能把状态码本身理解为偶发业务错误；也不能把所有 406 都认定为有效密钥下发，是否存在头、能否成功解包及 mode 都需要检查。

尚无证据表明必须调用某个专门 URL 才能得到 `main_hmac`。本地实验使用 homefeed 路径，证明客户端处理机制不要求替换为专用路径，**不证明真实服务器会对任意路径下发密钥**。也尚未捕获全新安装状态下的首个网络请求，无法确定 App 是否主动预热某个接口、实际哪个请求首次写下当前 mode-4 缓存。实验从已初始化的库开始，未覆盖 `initializeNative` 第一次执行的全部副作用。

现有 Python 客户端仍以有效 mode-4 XML 为前置条件；本节只新增对 native 首次请求状态和挑战重试的证据，没有把 mode 0/1 或从空设备到完整身份的流程冒充成已实现功能。

## main_hmac 的写入者与网络来源

**直接发起写入的是 libxyass 的响应处理函数 `0x73d74`，由 `Native.intercept` 在 `0x6dc6c` 调用。值来自 HTTP 响应头 `xy-ter-str`；Android SharedPreferences 负责把它序列化到 `s.xml`。** 当前确认的这条路径不在客户端重新生成或加密存储值，而是原样保存服务器给出的字符串。

```text
Native.intercept                                      0x6887c
  → 网络响应返回
  → 响应处理函数                                      0x73d74
       Response.code()                                0x74300
       code == 406                                    0x73f50 比较 0x196
       Response.header("xy-ter-str")                  0x74fa4
       header != null
       Context.getSharedPreferences("s", 0)           0x74b20
       prefs.edit()                                   0x74b4c
       editor.putString(context.token + "_hmac", value) 0x74224
       editor.commit()                                0x75088
       sub_75484(env, 同一个 value, context)            0x750dc
         → Base64 解码、device_id 绑定解密、更新内存 key
```

这里的键名实际取自 `context + 0x18` 的 C++ string；`initialize("main")` 建立的值为 `main_hmac`。`commit()` 使用内部 Boolean JNI wrapper `0x78460`，其中最终 JNI 调用在 `0x784d4`；不要把这个中转地址误当作独立的写入业务函数。

### 运行时方法映射

Frida 16.6.5 attach 到 Pixel 4 的现有进程后，用当前 Java 类解析方法 ID，与 native 缓存的 ID 逐一比较；另读取已确定为 jstring 的全局引用。没有调用写入函数、清除缓存或发送请求。

| native 全局地址 | 实际内容 |
|---|---|
| `0xbf380` | `Context.getSharedPreferences(String,int)` |
| `0xbf3d0` | `Response.code()` |
| `0xbf3d8` | `Response.header(String)` |
| `0xbf3e0` | 字符串 `xy-ter-str` |
| `0xbf3e8` | `SharedPreferences.edit()` |
| `0xbf3f0` | `Editor.putString(String,String)` |
| `0xbf3f8` | `Editor.commit()` |

工具：[inspect_shield_writer.js](../artifacts/scripts/inspect_shield_writer.js)、[run_shield_writer_inspect.py](../artifacts/scripts/run_shield_writer_inspect.py)。结果：[globals.jsonl](../artifacts/emu_out/xyass/writer/globals.jsonl)。反汇编保存在 [response-handler.asm](../artifacts/emu_out/xyass/writer/response-handler.asm)。方法映射和原始指令共同确定写入者，不依赖 CFF 截断后的伪代码。

### 原始 ELF 分支验证

[verify_shield_writer.py](../artifacts/scripts/verify_shield_writer.py) 在 Unicorn 中执行原始 `0x73d74`，仅模拟 JNI 对象、响应内容和持久化接口，在 `0x75484` 解包入口停止；没有修改手机文件。字符串 `s` 由原始 ELF 的字符串生成路径产生，并非模拟器预设的返回文本。

```sh
.venv/bin/python artifacts/scripts/verify_shield_writer.py
```

[offline-cases.json](../artifacts/emu_out/xyass/writer/offline-cases.json) 的 8 个用例全部通过：

| 响应条件 | 到达写入/解包入口 |
|---|---|
| 200 或 403，即使有该响应头 | 否 |
| 406，响应头不存在（null） | 否 |
| 406，响应头为空字符串 | 是，保存空字符串，再交给解包函数 |
| 406，任意非空测试字符串 | 是，原样保存，再交给解包函数 |
| 406，当前 XML 的完整字符串 | 是，保存值逐字节相同 |
| 406，旧抓包中的真实响应头 | 是，保存值逐字节相同 |
| 406，模拟 `commit()` 返回 false | 仍继续进入解包函数 |

这也限定了结论：该路径**先提交存储，再尝试解包**；进入写入分支不代表内容一定是有效密钥，也不代表磁盘提交一定成功。上述用例验证写入分支和调用顺序，没有把模拟 JNI 的成功当成真实磁盘写入观测，也没有验证后续重试请求是否成功。

### 真实下发值的独立验证

旧的 [curl Android 抓包](../artifacts/emu_out/api_probe/curl_android/20261127_114936.json) 保存了一次真实 HTTP 406，以及 128 字符的 `xy-ter-str`。将该响应头传给原始 ELF `0x85f94` 和纯 Python `decode_main_hmac`，结果逐字节相同：

- Base64 解码后为 96 字节；解包记录为 80 字节。
- 记录头为 `01000000000000000000000000000000`，mode 为 **1**。
- `[16:80]` 的 64 字节 key 与当前 XML 的 mode-4 key 完全相同，SHA-256 为 `c98810fd91277e17eedcd0c3a1700fa668d1523c0aca41476215bb66d1c85f4e`。

因此 `xy-ter-str` 确实能承载与当前设备 key 对应的加密记录。**这份抓包不是当前 XML 字符串的逐字节来源证明**：抓包记录是 mode 1，当前 XML 解包是 mode 4、81 字节。不能把它直接写进现有 mode-4 Python 签名流程；`unpack_main_hmac` 拒绝 mode 1 是正确行为。

现已确认“服务端响应头 → native 存储 → 后续初始化读取”的客户端路径；服务器如何生成记录、何时选择 mode 1/4、当前 mode-4 值首次由哪一个请求下发，仍没有足够证据。

2026-11-27 补充（/tmp/xiaomi_anon2 原生镜像实验，`activate-native-mirror-result.json`）：对伪造设备**不带 shield 头**直接 POST activate → 406 + `xy-ter-str` 为 **mode 1、key 与该设备此前经搜索 406 拿到的完全相同**。这给出两个新结论：（1）**无缓存的首次请求确实走"无盾发出 → 406 → 存 verbatim → 带 key 重试"的 native 路径**，406 即下发机制本身；（2）**服务端按 deviceId 持久跟踪盾 key**（无盾请求也能查出该设备现役 key 并原样重发 mode-1 重确认记录），key 的签发上下文（哪个端点触发）不影响其跨端点可用性。s.xml 内记录形状（重组的 80B/`50000000` vs 原生 81B/`00000000`）只存在于本地存储，shield 头仅消费 64B key，不进入线上字节。

## 纯 Python 解包算法

现在完整实现位于 [algorithm/shield/storage.py](../algorithm/shield/storage.py)，并通过 [shield_from_xml](../algorithm/shield/envelope.py) 接入计算入口。运行时只需要 Python 标准库；不会加载 ELF、Unicorn、Frida、手机或本地密码库。

数据链已经闭合：

```text
XML 的 main_hmac 文本
→ 标准 Base64 解码
→ 自定义密钥扩展的 AES-128-CBC 解密
→ 按 native 行为去除尾部 padding
→ 校验记录长度、条目表及偏移边界
→ 读取 LE32 mode，要求 mode == 4
→ record[16:80]，64B HMAC key
→ 原有 shield_digest / 序列化 / RC4 / Base64
```

### 设备 ID 到轮密钥

传入解包函数的是完整 device_id 字节和长度，但 CBC 包装器只复制前 16 字节，不足补零：

```python
key16 = device_id.encode('utf-8')[:16].ljust(16, b'\0')
```

这里按 **UTF-8 字节**截取，不按字符，也不去掉 UUID 的连字符。设备 ID 后缀不影响这把解密密钥；后续 shield 载荷仍包含完整 device_id，所以更改后缀仍会改变最终 header。

将 key16 按四个大端 32 位字读取，分别异或：

```text
F1892131 FF001123 F1001356 F1234890
```

得到 `W[0..3]`。每轮按 AES-128 的 RotWord/SubWord/XOR 链扩展，但使用以下完整 32 位轮常量，而非标准 AES Rcon：

```text
12310000 02000100 04020000 08020200 10102000
30020400 40002000 80002000 1B002000 36200200
```

```text
W[4r]   = W[4r-4] xor SubWord(RotWord(W[4r-1])) xor RCON[r-1]
W[4r+1] = W[4r-3] xor W[4r]
W[4r+2] = W[4r-2] xor W[4r+1]
W[4r+3] = W[4r-1] xor W[4r+2]                 r = 1..10
```

S-box、10 轮 AES 分组变换、CBC 的前一密文块异或关系均保持标准行为。差异集中在初始密钥异或和 Rcon；直接调用标准 AES 并只传 device_id 前 16 字节会得到错误结果。

固定 IV 为：

```text
31 01 32 34 04 02 08 61 66 7a 66 66 07 17 66 39
```

它不是文本的十六进制解码后再做一轮变换；以上就是 16 个实际 IV 字节。

证据地址均为本 ELF VA：

| 位置 | 作用 |
|---|---|
| 0x85688 | CBC 解包包装器，复制/补零 device_id 并处理尾部长度 |
| 0x85e64 | key16 的 memcpy |
| 0x895f4 | 修改后的正向密钥扩展 |
| 0x896d4 / 0x8985c | 前两个初始 word XOR 常量的装载位置 |
| 0x221b4 | 10 个 LE32 Rcon 常量的原始表 |
| 0x8aefc | 将正向轮密钥转换为解密表表示 |
| 0x8d148 | 单块 AES 解密 |
| 0x8e31c | CBC 分组循环 |
| 0x1d590 | 固定 IV 的原始 16 字节 |
| 0x86584 | 解包后记录的结构校验 |

Python 保存的是正向的 11 组轮密钥，由逆轮运算直接消费，不需要模仿 native T-table 解密调度的内存表示。验证时把 Python 大端字与 native 小端存储的同一 32 位数值对齐后逐字比较，避免把端序差异当成算法差异。

### 本例明文及 padding

96 字节密文解密后：

```text
04000000040000000000000000000000
2b2a78f4d9f32dc8649445207f43b109
ed9344903c08f73f8ec71fbbf6d84f13
f0516913e8bc1372615b780fd6182809
8965f2294fe2aec1e41549204bff8ea4
00
0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
```

最后 15 字节是本例的 padding；去掉后得到 **81 字节记录**：16 字节头、64 字节 key、1 字节尾部 `00`。该 `00` 属于记录，不能和 padding 一起盲目 strip。native 接受长度至少为 80 的记录，不要求所有记录都恰好 81 字节。

native 去 padding 与严格 PKCS#7 不完全相同：只读取末字节 `p`，要求 `p <= 16`，然后去掉 p 字节；`p=0` 时不去除，不逐字检查尾部内容。实测 unequal-padding 和 padding0 都被 native 接受，padding17 被拒绝。`decode_main_hmac` 保留这个行为；通用 `_aes128.cbc_decrypt` 默认仍严格校验 PKCS#7，二者没有混用。

### 记录解析与边界

`0x86584` 的校验已复现，避免仅切出 `[16:80]` 就接受错误记录：

- 长度至少 80 字节；偏移 0 的 LE32 为签名 mode，计算入口只支持 mode 4。
- 偏移 4 的格式标记不大于 3 时，偏移 5 的条目数必须为零；标记大于 3 时可带条目。
- 条目表从偏移 80 开始，每条 8 字节，不能越过记录末尾。
- 每条包含四个 LE16；第一个是零结尾名称的偏移，后两个是值的偏移和长度，均按 native 校验边界。第二个 word 在此校验器中未使用，未擅自赋予语义。
- 头部偏移 12、14 的两个 LE16 表示一段附加区间；长度非零时，区间结束不能超出记录。

其他 mode 的记录可以解密，但 `unpack_main_hmac` 明确报 unsupported mode，不会把其他算法的 key 静默送给 mode-4 签名器。缺失字段、非法 Base64、空密文和非完整分组均报告异常。本实现不会模拟首次启动的 key 创建、存储写回或损坏缓存的自动回退。

## 完整调用与复现

```python
from algorithm.shield import shield_from_xml

header = shield_from_xml(
    'algorithm/tests/fixtures/shield/s.xml',
    open('algorithm/tests/fixtures/shield/message.bin', 'rb').read(),
    device_id='2261a27b-6e87-4e47-abb9-4d3d5b03bcfc',
    build='9540805',
    timestamp_ms=1795688004710,
    time_offset_ms=914100,
)
```

命令行入口同样只依赖标准库：

```sh
python3 -m algorithm.shield \
  --prefs algorithm/tests/fixtures/shield/s.xml \
  --message algorithm/tests/fixtures/shield/message.bin \
  --device-id 2261a27b-6e87-4e47-abb9-4d3d5b03bcfc \
  --build 9540805 \
  --timestamp-ms 1795688004710 \
  --time-offset-ms 914100
```

输出：

```text
XYjf4AB1Vpnoqm16RIlZz5ZE0D9opW0aqdw1nD42axcofde8Ch/BgkM9+FzcVdca4fh7UojE3+WQqSh3BW8A1PbQYoO55JLk9L+WtQA96UqvpSjsQSjhScUI0A
```

这个值与原始 intercept trace 完全一致，计算入口不读取 fixture 中的 `ssk_hex`、digest 或最终 header。它们只作为测试预期结果。

验证命令：

```sh
python3 -m unittest algorithm.tests.test_shield
.venv/bin/python artifacts/scripts/verify_shield_init.py
```

独立 ELF 对拍结果：64 组绑定字符串/轮密钥（包括空、短、长及多字节 UTF-8 输入），128 个随机分组，13 种记录长度 `80,81,82,95,96,97,111,112,127,128,129,255,256`，以及 10 个 padding/结构边界案例全部一致。此前错误地尝试标准 AES 的假设已被排除。原始 IV/Rcon 表也直接从 ELF 核对，不是从这一条明文拟合后写死。

6 个离线单元测试同时覆盖完整 XML→shield、错误 device_id/缺字段/Base64、共享标准 AES 的已知答案、原有摘要/RC4 封装与 48 个旧 header。详细验证结果仍写在 [verification.json](../artifacts/emu_out/xyass/init/verification.json)。
