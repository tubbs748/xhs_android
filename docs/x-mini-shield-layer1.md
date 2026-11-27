# shield 参数还原：入口与输出层

本文已根据原始 ELF 和完整 RC4 明文校正。完整算法、输入 hexdump、Python 示例和验证范围见 [shield-algorithm.md](shield-algorithm.md)；摘要细节见 [摘要层](x-mini-shield-layer2.md)。

## 参数归属

HTTP header 的实际名字是 **`shield`**，没有 `x-` 前缀。Java `com.xingin.shield.http.XhsHttpInterceptor.intercept` 转发到 `Native.intercept(chain, cPtr)`，native 实现在 **libxyass.so + 0x6887c**。

`artifacts/emu_out/xyass/recon3.log` 的 HDR-BEFORE 不带 shield，HDR-SENT 带 `shield: XY…`；其 48 个不同输出均能由恢复出的 RC4 key 解码。

## JNI 边界

由 `artifacts/scripts/hook_xyass_recon4.js` / `artifacts/emu_out/xyass/recon4.log` 的 RegisterNatives 观测确认，偏移属于 libxyass：

| Java Native 方法 | 偏移 |
|---|---|
| initializeNative()V | 0x53520 |
| intercept(Chain,J)Response | 0x6887c |
| initialize(String)J | 0x762dc |
| updateCachedSsk([B,String)V | 0x770cc |
| setTimeOffsetMillis(J)V | 0x77bc4 |
| getTimeOffsetMillis()J | 0x78a34 |
| getRuntimeDataAccessV1()J | 0x78a74 |
| getRuntimeDataSnapshotReaderV1()J | 0x78ab4 |
| destroy(J)V | 0x77c20 |
| x25519Native([B,B)[B | 0x4c70c |

## 计算管线

```text
精确 message + 64B SSK
  → mode-4 自定义 MD5 压缩上的 HMAC
  → 16B digest
  → app_id / mode / flags / build / device_id / digest / wall-time / offset
  → 本例 88B 明文
  → RC4，固定 72B key，88B 密文 C
  → C[:2] || 00 07 || C[2:]，本例 90B
  → 标准 Base64，120 字符
  → XY 前缀，122 字符
```

完整序列化/加密/编码函数 FDE 范围是 `[0x7c59c,0x806a8)`。`0x7ef0c` 附近是 RC4 KSA，`0x7f7b4` 附近是 PRGA，`0x7e704` 附近是 Base64 代码块。混淆后的 IDA chunk 名称和自动识别长度不能用作完整函数范围。

关键 trace 锚点来自 `artifacts/emu_out/xyass/trace/qbdi_20261126_181323_libxyass.so+0x6887c_1.txt`：

| 证据 | 行号或 PC |
|---|---|
| 精确 3091 字节签名 message | L41264 |
| mode-4 hash 常量初始化 | L32342–32352，0x86f18 / 0x86f20 |
| app_id、mode、flags 写入 | L330800–330825 |
| 本机时间 gettimeofday | L332012，PLT 0xb1200 |
| 时间 offset 从 0xbab00 读取 | L332004 |
| 固定 RC4 key 地址解析 | L334106，0x7ef8c，ELF VA 0x1fe6c |
| 88 字节输入读取和输出写入 | L338880–341010 |
| `00 07` 插入 | 0x7fbbc / 0x7fbc4 / 0x801e0 |
| 最终 `NewStringUTF("XY…")` | L344698 |

## 旧结论纠正

- `8dfe` 是该密钥与明文下得到的密文前两字节；不是固定明文 magic。RC4 处理 **88 字节**，不能跳过开头两字节后仅解密 86 字节。
- `0x7f028` 的循环属于 RC4 KSA 展开，不是独立校验和算法。
- `0x87148` 是自定义 MD5 压缩，不是 SHA-2 类候选。它的完整 FDE 范围为 `[0x87148,0x895f4)`。
- `0x727cc` 的十六进制转换代码位于 libxyass，不能因 trace 导入时 module 字段为 libtiny 就声称跨库调用；最终被 hash 的数据也没有转成这份 hex 文本。
- 3091 字节并非 URL 全文，而是 path、encoded query 与选中 header 的值直接拼接。
- recon3 变化的中段主要含摘要，不能仅按密文变化范围判断是时间戳。
- 时间 offset 不是 uptime，已由 JNI setter/getter 对同一 global 的读写证实。

保留这些纠正是为了避免后续分析继续沿用错误的层划分。可执行实现和完整样本现已保存到 algorithm，不再依赖临时目录。
