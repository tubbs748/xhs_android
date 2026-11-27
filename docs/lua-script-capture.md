# libtiny 下发 Lua 脚本抓取与行为结论

分析日期：2026-11-26。样本为小红书 Android 的 ARM64 `libtiny.so`，SHA-256 为 `b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`，与测试机安装文件一致。测试机从未登录账号。

## 已确认的结论

未登录也能下载 Lua。本次存在两条独立加载链，不能将它们混为同一份脚本：

| 加载链 | 行为 | 本次结果 |
|---|---|---|
| `__p__` | POST `pull_ramos` 获取任务列表，下载/解密/执行任务，随后 `push_banks` 汇报 | 返回 `code=-100,data={}`，没有取得该链二阶段任务 |
| `__c__` | 优先使用内联 Base64 脚本，否则解密 CDN 链接、GET 密文并加载 Lua | 成功取得 281 字节真实下发字节码，完整恢复其行为 |

`pull_ramos` 返回的“登录已过期”是服务端文案，不能推断用户曾经登录，也不能推断全部 Lua 下载都要求登录。该请求的 `i` 是加密的进程信息 JSON，`x` 是加密的 RSA 公钥；旧“i 是会话 ID”的解释已撤销。

## 捕获的脚本与装载路径

```text
libtiny+0x540D5C → 0x710FA4(..., "__c__")：加载 3,028 字节启动包
  → 解密加密链接：118 字节 CDN URL
  → GET cgljdhvyzxm.xhscdn.com/c/aa9175f59340c20efc623521dc616ad5.enc
  → 收到 288 字节密文
  → crypt.aes_decrypt：281 字节私有 Lua 字节码
  → Lua load(code) → libtiny+0x718F88 → 0x710FA4：加载返回 0
  → 执行并生成结果表
```

下载带 sign/t 查询参数，完整请求保留在[真机事件流](../artifacts/runtime/lua_capture/normal_launch/events.jsonl)。脚本文件名是明文字节码的 MD5：`aa9175f59340c20efc623521dc616ad5`。因此此前把这份 `.enc` 当作 WASM 字节来源候选的判断已撤销。

32 字节密钥材料来自 `base64_decode(remote_enc_key)`；前 16 字节为 AES-128 key，后 16 字节为 CBC IV，使用 PKCS#7 padding。对加密 URL 和响应密文独立解密，均与真机捕获的明文逐字节一致。此结论仅覆盖本次下发链。

字节码开头 `01 01 01 07 17...`，不是标准 luac 文件。末尾校验 `38 3E BB 29` 与该私有加载器的 SHA-256 派生 uint32 校验一致。加载器能正常接受这份数据。

## 实际采集与检测行为

脚本只有 1 个 Proto、23 条指令、13 个常量，没有子函数。完整语义如下；这是分析恢复代码，不是原始源码：

```lua
local context = hybrid.getContext()
local now = os.time()
local getPackageName = context:import('getPackageName')
return {
    x9 = tostring(getPackageName(context)),
    x6 = 'android_default_ok',
    x7 = 'android_default_v1',
    x8 = now,
}
```

实际采集只有当前应用包名和秒级时间。该脚本没有 root、Frida、Xposed、模拟器、调试器检测，也没有枚举安装应用、读取位置、联系人、设备 ID 或传感器。`android_default_ok` 是固定字符串，不能理解为完成这些检测后的安全结论。这里不排除其他下发版本及宿主 native 拥有更多检测能力。

## 加载器补充的结果字段

| 字段 | 含义 | 本次值或来源 |
|---|---|---|
| x9 | 应用包名 | `com.xingin.xhs` |
| x8 | `os.time()` 秒级时间 | `1795675274` |
| x6 | 固定状态标记 | `android_default_ok` |
| x7 | 固定脚本版本标记 | `android_default_v1` |
| x3 | 调用方传入的毫秒时间 | `1795675274473` |
| x4 | 时间与内存计数的混合值 | `1795675306450` |
| x5 | 脚本指纹 | `hex_encode(md5(code))` |
| xv | `__c__` 加载器版本 | `8` |

x3/x4 仅在原表对应字段为 nil 时补齐；x5/xv 由加载器覆盖赋值。计数保存在 Lua 全局 `t`：

```lua
t = (t or -1) + 1
x4 = (((t + ((-time) & 4095) + time) ~ time) + time)
```

此构建的 `crypt.md5` 返回 32 字节大写 ASCII 摘要，再经 hex_encode 得到 64 字符 x5；解回 ASCII 为 `AA9175F59340C20EFC623521DC616AD5`。x4 是计算字段，不是新增的设备数据。完整值见[真机结果表](../artifacts/runtime/lua_capture/recovered/cdn.default.result.json)。结果生成已确认，native 后续消费及最终上报字段尚未闭环，不能直接套用另一条链的 `push_banks`。

## 缓存与验证

已确认 Lua 内存缓存：编译函数保存在 `remote_chunk`，配套 `remote_link/remote_enc_key/remote_hash`。相同链接和密钥再次执行时复用函数，不再下载。内联脚本对应 `script_chunk/script_key/script_hash`。

磁盘侧扫描 app cache/jcaches 的 578 个文件及 2,186 个 ZIP 成员，约 26.5 MB 展开数据，未找到可识别的该脚本包；MMKV/shared_prefs 检查也未找到本次链接/密钥明文。这不证明所有位置或未知加密格式都不存在缓存。[扫描记录](../artifacts/runtime/lua_capture/cache_scan.json)。

真机 `__c__` 内存恢复得到 7 个 Proto：启动包 6 个、CDN 脚本 1 个。真实字节码又在原始 VM 中离线执行，修改包名和秒级时间后只影响 x9/x8；执行完整启动包得到与真机一致的全部 8 个字段，第二次不再请求 HTTP。离线验证明确替换 Android/time/HTTP 和 crypt 回调，密码结果另作独立验证，并非声称整个 native 环境已模拟成功。[验证结果](../artifacts/runtime/lua_capture/offline_cdn/execution.json)。

## 导出产物与继续入口

| 产物 | 说明 |
|---|---|
| [cdn.default.decoded.bin](../artifacts/runtime/lua_capture/recovered/cdn.default.decoded.bin) | 281 字节真实 Lua 明文，SHA-256 `fb23d4dd4adc2639abd50ba852095fd761d81395dba6a19630c422e3648aa094` |
| [cdn.default.encrypted.bin](../artifacts/runtime/lua_capture/recovered/cdn.default.encrypted.bin) | 288 字节原始 CDN 响应 |
| [cdn.default.recovered.lua](../artifacts/runtime/lua_capture/recovered/cdn.default.recovered.lua) | 完整脚本语义恢复 |
| [cdn.bootstrap.decoded.bin](../artifacts/runtime/lua_capture/recovered/cdn.bootstrap.decoded.bin) | 3,028 字节 `__c__` 启动包 |
| [cdn.metadata.recovered.lua](../artifacts/runtime/lua_capture/recovered/cdn.metadata.recovered.lua) | 加载器补字段逻辑 |
| [manifest.json](../artifacts/runtime/lua_capture/recovered/manifest.json) | 长度、哈希及原始捕获文件映射 |

复用工具为 [capture_tiny_lua.py](../artifacts/scripts/capture_tiny_lua.py)、[extract_tiny_lua_live.py](../artifacts/scripts/extract_tiny_lua_live.py)、[probe_tiny_cdn_lua.py](../artifacts/scripts/probe_tiny_cdn_lua.py)。下一步有效入口是结果表的 native 消费路径、enc_link/enc_key/script_b64 的配置来源，以及自然获得有效 `pull_ramos` 任务后在 `0x710FA4/0x54A620` 捕获新脚本。更细的原始证据见 [Lua 分析记录](03-libtiny-emulation-wasm.md) §6.6。
