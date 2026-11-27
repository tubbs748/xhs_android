# shield 参数还原：mode-4 摘要层

当前实现是 [algorithm/shield/digest.py](../algorithm/shield/digest.py)，参数表 [shield/tables.json](../algorithm/shield/tables.json)。它从 **64 字节 HMAC key + 原始 message 字节** 计算 16 字节 digest。完整输入、序列化和输出层见 [shield-algorithm.md](shield-algorithm.md)。

当前 key 的实际初始化来源已由 [s.xml/main_hmac 分析](shield-initialization.md) 确认。下文及接口中的 `SSK`/`ssk64` 是此前命名；不能把它当成 `updateCachedSsk` 来源已经证实。

## 结构

```text
H' 的块大小：64 字节
H' 的初态（native 内存顺序）：10325476 98badcfe efcdab89 67452301
inner  = H'((SSK xor 0x36) || message)
digest = H'((SSK xor 0x5c) || inner)
```

状态的值来自标准 MD5 IV，但内存顺序为 D,C,B,A；轮运算是本库的变体，不等价于标准 MD5。digest 直接把四个终态字按小端编码为 16 字节，没有截断 SHA 或转 hex 的步骤。

native 的 pad 工作区容量为 128 字节，实际 hash 描述符 `0xb7bc8 + 0x30` 给出 block size 64。此前将它称为“128 字节块但丢掉后半块的 HMAC 变体”不准确。对于这里支持的 64 字节 key，数学上就是以 H' 为 hash 的 HMAC 结构。更长 key 的归一化路径不在此实现范围内。

## 压缩公式与参数表

把 64 字节块读为 16 个 LE32 字 `M[0..15]`。每次压缩保留输入状态 `I[0..3]`，逐轮产生 `n[0..63]`：

```text
n[i] = b + rol32(a + F(i//16,b,c,d) + M[m] + K'[i], ROT[i]) mod 2^32

F(0,b,c,d) = d xor (b and (c xor d))
F(1,b,c,d) = c xor (d and (b xor c))
F(2,b,c,d) = b xor c xor d
F(3,b,c,d) = c xor (b or (~d & 0xffffffff))

output = I + [n60,n63,n62,n61]，逐字模 2^32 相加
```

`roles[i] = [a_source,c_source,d_source,message_index]`。`["I",k]` 引用本块初态，`["n",k]` 引用已计算的轮结果。`b` 在首轮取 `I[1]`，通常取 `n[i-1]`；具体偏移由 `bsrc_dev` 覆盖：

```text
39 → 35, 40 → 38, 41 → 37, 42 → 39, 43 → 41, 44 → 43
```

这是按照实际指令计算顺序建立的标量表示。不能强行替换成标准 MD5 的 A/B/C/D 滚动模板，也不应把所有寄存器调度差异都称为算法改动。`ROT`、消息索引、轮常量和源引用共同定义完整运算。

例如首轮：

```text
a = I[0], b = I[1], c = I[2], d = I[3]
m = 0, K' = 0xe9c9b756, ROT = 6
n0 = b + rol32(a + F(0,b,c,d) + M[0] + 0xe9c9b756, 6)
```

## 常量来源：不是从单次 digest 拟合出的数

原始 ELF `0xbaf70` 保存 mode-4 的 64 个基础常量。native `0x86db8` 从该地址取表，调用 `0x86e00` 初始化上下文，将 IV 和常量复制到上下文中；常量位于 `ctx+0x5c`。例如 trace L32342 读出 `d71ba479e9c9b756`，L32352 写入 `0x7b3f4a7e6c`。

Python 的 `KP` 表是折算到所选轮顺序后的**有效常量**，不是直接将 `0xbaf70` 的 256 字节依序粘贴。这两个表有以下差异：

| 轮索引 | ELF 原表相同索引 | Python 有效值 |
|---:|---|---|
| 16 | f61e2562 | f6002500 |
| 19 | e213fbc9 | e20011c9 |
| 29 | e9f6c7aa | e9100000 |
| 39 | eaac27fa | d4ec1095 |
| 40 | d4ec1095 | eaac27fa |
| 41 | d9dcd039 | e6dc88e5 |
| 42 | e6dc88e5 | d9dcd039 |

前三项吸收了常量在实际运算中的变换，后四项反映这份表示的执行顺序。因此替换 JSON 为裸 ELF 表会算错。表对本 ELF/mode 是固定的；SSK 只改变输入的 ipad/opad 块，不派生这张表。

独立验证没有向模拟器注入 JSON 表：运行原始 native 初始化函数，再执行原始压缩代码，在 128 组随机数据、随机初态下与 Python 对拍。这比同一消息连续块的对拍更能排除“只适用于样本中间值”的风险。

## 流式更新与 padding

完整消息先按 64 字节分块，尾部追加 `80`、足够的零，使长度模 64 等于 56，最后追加实际输入总长度的 LE64 bit count。ipad/opad 的 64 字节也计入长度。

本例 message 3091 字节：

| 阶段 | 输入 | 压缩块数 | bit count |
|---|---|---:|---:|
| inner | ipad64 + message3091 | 50 | 0x6298 |
| outer | opad64 + inner16 | 2 | 0x280 |

trace 共 3328 条轮旋转，即 `52 × 64`。两个预计算 pad 的输出分别为：

```text
ipad 后：[b81a14ac,6708762f,90252533,9f98af94]
opad 后：[c1c41265,57fa67e4,6f9ffb63,29511ec2]
```

这些是经过一块压缩得到的状态，不是另一个神秘的“自定义 IV”。最终结果：`18dd20556cdaeded6dcea5e39e40b1e3`，随后位于本例 RC4 明文偏移 `0x34..0x43`。

## 函数边界与独立验证

| native 入口/范围 | 含义 |
|---|---|
| `[0x84604,0x8533c)` | HMAC key/pad 设置逻辑，含多种 hash 选择 |
| 0x86db8 | 本次 mode-4 hash 初始化 wrapper |
| `[0x86e00,0x87148)` | 初始化 IV、计数器、buffer 和常量表 |
| `[0x86b98,0x86c9c)` | 流式 update |
| `[0x86c9c,0x86d70)` | padding、finalize、写出 16B |
| `[0x87148,0x895f4)` | 64 轮压缩，支持多个 block |

注意 `0x86ba4` 只是 update 函数序言中的一条指令，不能拿它当入口；IDA 自动给出的 `0x87148..0x87b20` 也只是部分 chunk。

```sh
python3 -m unittest algorithm.tests.test_shield
.venv/bin/python artifacts/scripts/verify_shield_native.py
```

验证脚本对原始 ELF 重定位并执行真实指令，只有 memcpy/memset 用等价 shim。128 组随机压缩和 19 种完整双 hash 消息长度全部通过，覆盖 55/56、63/64 等 padding 边界及分段 update。结果在 `artifacts/emu_out/xyass/shield-native-verification.json`。这些验证证明当前 mode 的算法等价性，不代表其他 mode 或所有请求输入拼装方式均已验证。
