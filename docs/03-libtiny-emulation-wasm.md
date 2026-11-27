# libtiny.so 深入：字符串解密、init_array 模拟与 WAMR 派生格式与装载流程判定

> 前篇: [02-libtiny-static-analysis.md](02-libtiny-static-analysis.md)。更新至 2026-11-26。
> 工具: IDA 9.2 MCP (xref/反编译) + Unicorn 2.1.4 模拟 (artifacts/scripts/，产物 artifacts/emu_out/)。
> 当前修复结果与旧结论撤销情况见 [04-indirect-jump-patching.md](04-indirect-jump-patching.md)。最终入口为 `artifacts/libtiny_ida.so.i64`；本篇中 v3、“全部普通编译器尾跳”及 `sub_5F69F4` 为解密核心的旧判断不能作为当前结论。修复后 `sub_5F69F4` 显示为字节拷贝逻辑，`sub_1668B8` 的精确字节变换见 docs/05；其编码状态与共享分发已通过 [单函数 CFF 清理实验](cff-single-function-cleanup.md) 消除。“计算尾跳”描述指令机制，不能据此断言它不是混淆。

## 1. 三个问题的答案速览

1. **init_array 模拟**：旧驱动 91 次调用中 86 次返回（含非 init 入口）；当前仅重放真实 init 项，以每项 10,000,000 指令预算达到 **89/89 返回**，并恢复 Lua 启动包，见 §6。旧字符串清单含 641 条，包括 as.* 全部 9 个 API 路径。工具链沉淀在 `artifacts/scripts/`（可复用，ELF 加载细节见其 README）。
2. **字符串解密函数（当前结论）**：链路为 `guard(init_fn) → sub_186AAC(工厂) → sub_5F69F4(字节拷贝) → sub_1668B8(字节变换)`，密文源包括 rodata `0x113198`。`sub_1668B8` 使用编码地址、条件选址和共享中转块实现 native 控制流分发；“不是字节码 VM”不等于“不是控制流混淆”。其五种字节运算和周期已恢复，见 docs/05；2026-11-26 的单函数 CFF 实验又将 41 条 BR 消除并完成差分验证，见 [实验文档](cff-single-function-cleanup.md)。此前“非混淆/VM”和“精确算法待确认”的判断已撤销。
3. **WASM 装载器（已修正）**：多模块 reader/缓存/循环依赖处理与 WAMR 的实现结构一致，不能继续认定为 wasm3。原始 ELF 的装载探针明确验证：magic 要求 `00 45 4c 46`（`\0ELF`）、version 要求 1，section ID 使用私有映射，导入/导出名称逐字节 XOR `0xAB` 后再做 UTF-8 校验（Custom section 名称例外，直接 UTF-8）。标准 WASM 输入会被拒绝；已确认函数体 opcode 私有重排，并以 `4C 2A B2` 完成 const42 模块装载、注册和实例化。详见 §5。

## 2. 解密链详解（问题②）

### 2.1 证据链

每个需要解密字符串的全局变量配一个 init_array 构造函数（模式完全一致，IDA xref 证实）：

```
sub_153CA4 (init_array[7], 0x153ca4):
  __cxa_guard 包装 (sub_152BB8=guard_acquire, sub_152CEC=guard_release; 两函数 xref 3921/3920,
  恰好每个静态构造一个调用)
  qword_8D2BB8 = sub_186AAC(&off_8D2000)   ← 字符串工厂
```

`sub_186AAC` 反编译 (0x186aac):
```c
v3[2] = xmmword_113198;                    // 从 rodata 密文表拷 32B
v0 = sub_150E44(23);                       // malloc(22+1)
v1 = sub_5F69F4(...);                      // 字节拷贝；旧“解密核心”命名已撤销
sub_1668B8(v1, 22);                        // 字节变换；存在编码状态与共享控制流分发
return v0;
```

- 密文实例（path1）：`0x113198: 63 d1 dd 97 ce 6f a4 84 93 f6 12 82 6e 56 79 75 93 c2 4e de 6b c5` — 22 字节密文 + NUL，与 malloc(23) 精确对应。
- **控制流结论修正**：编码表与偏移计算描述的是跳转实现方式，不能作为排除混淆的依据。`sub_1668B8` 的 `0x166EB8` 是六目标共享中转站点；先前恢复 switch 解决了静态可达性，后续按入口状态拆块才消除了分发。旧 v3 的“仍未连接、只能动态补 patch”不是当前状态，详见 docs/04、docs/05 和 [CFF 实验](cff-single-function-cleanup.md)。
- ~~host 域名串 (`xmmword_8D2CD0`) 的填充函数 0x187c54/0x1acb80 依赖运行时已初始化的表（离线模拟 fault @ wild pointer），**需 JNI_OnLoad 后的状态** `[未解决]`~~ **已解决（2026-11-25 静态闭环，见 docs/02 §7.1）**：`0x187c54` 是 libc++ std::string move-assign（`*(ctx+0x1458)` → `0x8D2CD0/8D2CE0`，`STRB WZR` 清源），`0x1acb80` 按 `xmmword_8D2CD0&1`（SSO 长短模式）选择不同延续目标。域名的值由 Java 经 JNI jstring 传入：`sub_19797C`（GetStringUTFChars/ReleaseStringUTFChars）→ `set_domain`（`tiny_fn_1B9B80`，move 进 `xmmword_8D2C90` + 重建 9 端点缓存）。离线模拟失败是因为 bare call 无 ctx/编码表分派上下文，非算法问题。两者（连同 `sub_19797C`、`loc_1A4D74`）都在 `sub_186B28`（注册 native 本体，0x186B28~0x1B67F8）函数体内部，是 flatten 后的分发器状态块、在命令处理期执行，不属于 init_array——cmd `0xDD520F7A` 探针轨迹穿过 `0x187bf0/0x187cb8` 证实（jni_audit/native_entry_probe.json）。

### 2.2 验证（模拟结果即证据）

Unicorn 跑完 init 链后，`qword_8D2BB8~BF8`（artifacts/emu_out/globals_dump.json）：

| 全局 | 解密值 |
|---|---|
| 0x8d2bb8 | `api/v1/profile/android` |
| 0x8d2bc0 | `api/v1/cfg/android` |
| 0x8d2bc8 | `api/v1/register/android` |
| 0x8d2bd0 | `api/v1/evd/upload` |
| 0x8d2bd8 | `api/v1/prb/android` |
| 0x8d2be0 | **`api/v1/dvf/gch/android`** |
| 0x8d2be8 | `api/v1/dvf/vat/android` |
| 0x8d2bf0 | `api/v1/dvf/vav/android` |
| 0x8d2bf8 | `/api/v1/dvf/vab/android` |

即 9 个 `https://as.<host>/<path>` 风控端点路径全量恢复（dvf = device verification 族；gch `[推测]` = get common headers，即 x-mini 系列头的获取/上报接口）。

## 3. init_array 模拟（问题①）

- 工具链：`artifacts/scripts/tinyemu.py`（ELF 加载/重定位/shim）+ `xhs_tiny_init.py`（驱动）+ README（加载细节文档）。依赖 unicorn/pyelftools，装在项目 `.venv`。
- 历史结果（旧驱动，不能当作当前成功率）：`init ok: 86 / 91`（DT_INIT_ARRAY 0x2c8=89 项 + DT_INIT 缺省 + 2 个 extra host 填充函数失败属预期）；堆内解密字符串 641 条（`strings_heap.txt`）；init 后全映像无 `\0asm` magic。
- 排错记录（复用者注意）：曾误把无 BASE 的绝对地址当映像地址读 —— 0x8d2bb8 无 BASE 时落在 .text（0x4d2bb8），读出的是指令字节，差点误判为"运行时生成代码"。

## 4. 解密内容的重大新发现

（全部来自 artifacts/emu_out/strings_heap.txt，均为运行时解密产物）

1. **第二个虚拟机：Lua 5.4 家族的定制实现**。标准库相关字符串（`setcstacklimit`、coroutine 库、`__gc/__close`、`string.pack/unpack`、utf8 库、LuaFileSystem 的 `attributes/chdir/mkdir/lock_dir`…）。libtiny = C++ 宿主 + **WAMR 派生运行时 + Lua 双 VM**。现已从原始 ELF 恢复并成功加载 Lua 内嵌启动包，业务为远程任务调度/结果回传，见 §6；其磁盘格式、对象布局、指令编码均不能套用未经修改的 Lua 5.4。
2. **Lua↔Java 桥**：`startActivity/getContext/sendBroadcast/requestHttp/unix_million/inChina/proxy/novirtual/newJavaString` + 类型标签 `_JOBJ/_JCLA/_JOA/_JIA/_JTA/_JVA/_JZA/_JBA/_JCA/_JSA/_JDA/_JFA/_JJA`（对象/类/各类数组/void/原始类型）。
3. **加密桥函数**：已确认 `crypt` 注册表含 `rsa_make_key/generate_key/aes/aes_decrypt/base64_encode/base64_decode/hex_encode/md5`，表地址 `0x8E1BE0`，见 §6。`_RK_` 是另外的字符串标记，不能仅凭明文出现就称其为可调用函数。
4. **守护 dex**：`com/xingin/tiny/daemon/e` + 隐藏 dex 文件名 **`fd2x1e4e2x3f1v2b1s.dex`** + `/system/bin/sh + CLASSPATH=/LD_LIBRARY_PATH=` 拉起序列（重复多次 = 多入口）。**libtiny 会脱离 app 进程拉独立 dex 守护进程** `[推测]`。
5. **反检测清单**：`magisk / zygisk / riru-core / xposed / invokeoriginalmethod / /proc/self/maps / [anon:bytehook-plt-trampolines] / /preload.so / /dorker / /system/lib64/libudf.so / /system/lib64/arm64/nb/libdl.so`。
6. **小米推送凭证**（明文 JSON）：
   - `com.xingin.xhs` → APP_KEY `5621724320058` / APP_ID `2882303761517243058`
   - 伪装包名 `com.tiny.basic`、`com.info.collect` 各配独立 APP_KEY/APP_ID `[推测]` 守护进程伪装身份
   - 配套 base64 串 `83Xw9q98lMNks1zW9qZtZK765m4y+TW0h3PA+q0EwSE=`、`ga4PQkh/yPKxhqZN4s55iMLWdB2XnmEPMt5jgvOOsy0=` `[推测]` RSA 公钥
7. **状态持久化 key**：`uniform_id / first_launch_time / last_launch_time / launch_count / blocklist`。
8. **撤销“残留密文必需运行时 key”的推断**：`0x159E20 → 0x527D44` 正是 Lua 启动包解码链。每项 2,000,000 指令的初始化预算不足以完成这项；独立执行工厂能完整返回 12,787 字节，按每项 10,000,000 指令重放后 89/89 项均返回。外层解码后仍存在私有字节码及字符串编码，不能用可打印率/熵判定解码失败。详见 §6.1。

## 5. 实际模块装载流程与标准性判定

本节依据当前打开的 `artifacts/libtiny_fixed.elf` 的原地址指令、只读辅助反编译，以及**原始未修改 ELF**上的 Unicorn 合成输入探针。导出 ELF 的新增分派块不作为格式判定依据；部分 F5 仍只显示分派桩，关键比较检查回到原指令复核。

### 5.1 运行时来源：WAMR 派生，而非先前断言的 wasm3

`0x810F7C` 的父模块缓存、全局已注册模块列表、正在加载列表、循环依赖检查、reader/destroyer、失败清理和注册流程，与 WAMR `wasm_runtime_load_depended_module` 对应。宿主函数表的签名 DSL 也与 WAMR native symbol 机制相符。依据是实现结构对应，不是单靠 trap/WASI/Emscripten 字符串；具体上游版本尚未定位，也不能声称未经修改的标准 WAMR。

对照：[WAMR 多模块装载源码](https://github.com/bytecodealliance/wasm-micro-runtime/blob/main/core/iwasm/common/wasm_runtime_common.c)、[WAMR 字节码装载源码](https://github.com/bytecodealliance/wasm-micro-runtime/blob/main/core/iwasm/interpreter/wasm_loader.c)。

### 5.2 已核实的装载链

```text
0x810F7C：按 name 装载依赖模块
  ├─ 查 parent + 0xF0 的子模块缓存
  ├─ 查 ctx[5] 的全局模块缓存
  ├─ 查 ctx[4] 正在加载列表，拒绝循环依赖
  ├─ reader = *(ctx[3]); destroyer = *(ctx[3] + 8)
  ├─ 0x8111A4：reader(name, &buffer, &uint32_size)，返回值低位表示成功
  ├─ 0x8111BC → 0x78F854：分配/初始化约 0x100 字节的模块对象
  │    └─ 0x78FF3C → 0x80AE70：头部、section 流及字节码解析/验证
  ├─ 0x77AF80：注册模块，保留模块名、模块对象和原 buffer/size
  └─ 注册进 parent 子模块列表；返回模块对象
```

失败路径会调用 `0x812A54` 卸载已分配模块，调用 destroyer 释放 reader 缓冲，并通过 `0x7893B4` 移除正在加载记录。成功时 buffer 的所有权进入注册结构，不能在 reader 返回后立刻释放。

**解析不等于实例化**：`0x78F854` 是模块加载/解析入口，不能将其直接命名为“解析并实例化”。`0x812FDC` 才是后续实例化入口；`0x77C2B4` 是其包装调用者，`0x83B314` 的另一处调用明确传入 `(module, 1, 0x2000, 0, NULL, 0)`。后续通过执行环境、函数查找与 `0x824480 → 0x828438` 进入执行。

另纠正旧参数含义：`0x810F7C` 的末两参数是错误缓冲区及容量，**不是 error callback/context**。`0x810208`、`0x80F0B8`、`0x788CB8` 最终调用 `vsnprintf/__vsnprintf_chk` 格式化错误。

### 5.3 格式的可复核差异

标准二进制头为 `00 61 73 6d 01 00 00 00`，见 [WebAssembly 二进制规范](https://webassembly.github.io/spec/core/binary/modules.html#binary-module)。本样本实际要求：

```text
00 45 4c 46 01 00 00 00
   E  L  F    version 1
```

它不是普通 ELF 的 `7f 45 4c 46`，也不是标准 WASM。

| 层次 | 本样本证据 |
|---|---|
| magic | `0x80DD54` 读取前四字节，`0x80DD64` 与 `0x464C4500` 比较；错误为 `bc invalid_0001!` |
| version | `0x80DC14` 读取偏移 4 的 uint32，`0x80D2F8` 比较 1；错误为 `bc invalid_0002` |
| section 外层 | `0x80E74C` 读 ID，`0x80C90C` 读长度的 LEB128 字节；标准 ID 1 被报 `error_6039` |
| 名称 | 导入/导出名经 `0x8108B8` 字符串池及 XOR `0xAB`，再由 `0x810AFC` 验证 UTF-8；Custom section 名称直接验证原文，不经过 XOR |
| 指令验证 | 标准 `41 2A 0B` 被拒绝；函数体私有编码 `4C 2A B2` 成功。完整 opcode 表未恢复；已恢复条目、初始化表达式例外及内部重写见 §5.8～5.10 |

穷举 256 个单节 ID，以一个零字节 payload 测试，只有以下 13 个进入节负载处理（不代表都能独立构成有效模块）：

`11 12 13 16 19 1b 1d 1f 20 21 22 25 26`（十六进制）。

初步多节探针确认 type/function/export/code；进一步用非空 table/memory/global/start/element/data、依赖 import 和 datacount 一致性实验核实了全部 13 个节的语义，见 §5.6。单节“零计数能加载”本身不作为语义证明。

标准 type 的 `0x60`、值类型 `0x7F`、若干 LEB128 计数和索引在这些探针中可继续解析；这说明它保留了 WASM 结构，但**不能直接把 magic 改回 \0asm 就当作标准模块**。

### 5.4 原始解析器实验结果

脚本：`artifacts/scripts/probe_wasm_header_audit.py`。报告：`artifacts/emu_out/wasm_loader_audit/header_probe.json`；关键指令：同目录 `anchors.json`。

| 合成输入 | 结果 |
|---|---|
| 标准空 WASM | 拒绝：`bc invalid_0001!` |
| `\0ELF + version 1` 空模块 | reader → parse → register 完整返回非空模块对象 |
| `\0ELF + version 2` | 拒绝：`bc invalid_0002` |
| 标准 const42 模块 | 在 magic 层拒绝 |
| const42 只改 magic | 在 section ID 层拒绝 |
| 再改上述四个 section ID | 到达名称解析，因明文名称 XOR 后无效而报 `error_6009` |
| 再把导出名 f 编为 `0x66 XOR 0xAB = 0xCD` | 通过名称层，进入指令验证后报栈类型错误 |

对照 `standard_const42.wasm` 已由本机 WABT `wasm-validate` 验证通过，`standard_const42.wat` 明确为导出 f、返回 i32 常量 42 的有效标准模块，排除测试模块本身不合法。

每入口上限 2,000,000 指令；解析器机器码完全未修改。只替换模拟环境的 reader、分配器/释放器、错误格式化及 TinyEmu 常规宿主服务。这证明上述解析行为。后续私有 opcode 的合成模块已成功装载及实例化，但真实业务模块仍未提取，亦未据此声称业务代码已成功执行。

### 5.5 需要撤销的旧推断

- WASI/trap/Emscripten 字符串不能独立证明 wasm3；当前实现链证据支持 WAMR 派生运行时。
- 文件中没有 `\0asm`，不等于模块必然加密或不在文件内；解析器本身使用了不同 magic。
- `vmp.m` 在 `0x16BA9C` 传入 `0x786724(exec_env, name, argc, argv)` 风格的调用链，经 `0x824480 → 0x828438` 执行；其中 4 是参数计数。**不能继续用这条调用把 vmp.a～vmp.m 定义为模块名**；至少此处 vmp.m 是函数调用名。
- `0x827FB8`、`0x7894C8` 的线性内存偏移分配/释放行为也不应继续称为模块 pre/finalize。
- “reader 内必然解密”“解密 key 运行时下发”“x-mini 算法已确定在这些模块中”均未建立完整证据链，撤销确定性表述。

### 5.6 分层加载器与全部 section 分发

当前可以把模块加载分成五层：`0x810F7C` 的依赖解析与缓存 → `0x78F854` 创建模块对象 → `0x80AE70` 扫描容器、构建节链 → `0x791D48` 分发节及后处理 → `0x7CC618` 对每个本地函数进行验证与预处理。之后才注册、实例化。

`0x80AE70` 先遍历完整文件，不会一读到 Function section 就立即顺序消费紧随其后的字节。它生成的 `Section` 节点为 32 字节：`+0x00 next`、`+0x08 uint32 id`、`+0x10 body_pointer`、`+0x18 uint32 body_size`。body_pointer 直接指向 reader buffer。`0x791D48` 能先取得 Function 与 Code 两节的范围，再调用函数解析器。

| 语义 | 标准 ID → 私有 ID | 解析入口 / 已核实行为 |
|---|---|---|
| Custom | 0 → `0x11` | `0x79A108`；名称长度为 LEB，名称直接 UTF-8；未知名称 x 的附加数据可接受 |
| Type | 1 → `0x12` | `0x79B664`；函数类型仍以 `0x60` 开始，解析参数/结果类型及 cell 数 |
| Import | 2 → `0x13` | `0x7A0D38`；解码模块名/字段名，解析 kind/类型索引，非宿主依赖回到 `0x810F7C` |
| Function | 3 → `0x16` | `0x7AC954`；同时消费 Function 与 Code 两节，构建函数对象 |
| Table | 4 → `0x19` | `0x7B3E38`；非空 funcref table/limits 探针通过 |
| Memory | 5 → `0x1B` | `0x7B7CA0`；非空 memory/limits 探针通过 |
| Global | 6 → `0x1D` | `0x7BB5A8`；类型、可变标志、初始化表达式 |
| Export | 7 → `0x1F` | `0x7BD50C`；名称经 XOR 解码，kind/index 保留结构 |
| Start | 8 → `0x20` | `0x7C1A18`；索引引用一个 `() -> ()` 函数的探针通过 |
| Element | 9 → `0x21` | `0x7C3074`；table、offset 初始化表达式和函数索引向量 |
| Code | 10 → `0x22` | `0x791D48` 内处理，重新检查 count；函数体主要在 `0x7AC954` 消费 |
| Data | 11 → `0x25` | `0x7C70F0`；memory、offset 初始化表达式及数据字节 |
| DataCount | 12 → `0x26` | `0x791D48` 内处理；1 个数据段配 count=1 通过，count=2 报 `error_6036` |

合法顺序不是简单按私有 ID 数值递增：DataCount 放在 Data 前可通过，放在 Data 后报 `error_6038`。重复 Type、Code 放在 Function 前也报 `error_6038`。未知 ID 为 `error_6039`；节长度越过文件末尾为 `error_6001`。

依赖 import 探针将 XOR 编码的模块名解码成 `dep`，实际调用 `reader("dep",...)`；测试 reader 故意返回相同自依赖模块后，触发正在加载列表的循环依赖路径。此实验验证递归装载结构，不代表真实 reader 来源已找到。

### 5.7 Code section 的磁盘布局与函数对象

Code section 的外壳和局部变量编码仍与 WASM 对应：

```text
22 | section_payload_size:uleb32
   | function_body_count:uleb32
   | repeated {
       body_size:uleb32
       local_group_count:uleb32
       repeated { repeat_count:uleb32, value_type:u8 }
       private_instruction_stream
     }
```

`body_size` 包括 locals 声明及指令，不包括 body_size 自身。Function section 保存每个本地函数的 type index；导入函数不占用这里的本地函数体。

`0x7AC954` 的恢复逻辑：

1. 分别从两节读取 function_count/code_count，必须相等；缺少对应节且另一节非空同样失败。
2. 为本地函数分配指针数组；逐个读 type_index，检查其小于 type_count。
3. 读 body_size，拒绝 0 或超出 Code section 边界的长度，计算 body_end。
4. 读 locals 分组，两遍处理：第一遍累加总数并检查溢出；第二遍校验类型并展开每个局部变量类型。
5. 分配 `64 + local_count` 字节对象，local_types 放在对象尾部；code 指向 buffer 中 locals 之后的位置，code_size 为剩余指令字节数。
6. 计算参数、结果、locals 的 cell 数，经 `0x810DF8` 建立参数及局部变量到 cell 偏移的表；继续下一个函数体。

精确读点：Function count `0x7AF6EC`、Code count `0x7AEBE8`、type index `0x7AF820`、body size `0x7B20A4`、locals 分组数 `0x7AEC48`、分组数量累计 `0x7B05E0`、展开时重读数量 `0x7AF978`、局部类型 `0x7ACE10`。`0x7B064C` 写入函数的 code 指针。Code 分发再次在 `0x792A34` / `0x7940D0` 读取两边 count。

已通过分配快照、混合类型探针及原指令复核的本样本 `Function` 布局：

| 偏移 | 字段 |
|---|---|
| `0x00` | 类型对象指针 |
| `0x08` | uint32 local_count |
| `0x10` | local_types 指针，通常等于 function + 0x40 |
| `0x18 / 0x1A / 0x1C` | uint16 参数 / 结果 / locals cell 数 |
| `0x20` | uint16 local_offsets[] 指针，包含参数 |
| `0x28` | uint32 max_stack_cell_num，验证结束由 `0x8044D4` 写入 |
| `0x2C` | uint32 max_block_num，由 `0x8044F0` 写入 |
| `0x30` | 尚未确定含义，不套用上游结构字段名 |
| `0x34` | uint32 code_size，不含 locals 声明 |
| `0x38` | 指令指针，直接引用原 buffer |
| `0x40...` | 展开的 local_types 字节 |

Type 对象前 8 字节依次为四个 uint16：参数数量、结果数量、参数 cell 数、结果 cell 数；随后为参数及结果类型字节。i32/f32 占 1 个 cell，i64/f64 占 2 个 cell。

示例参数 `[i32,i64]`、locals `[i32,i32,i64]`：参数 cell=3、结果 i32 cell=1、locals cell=4，offsets 为 `[0,1,3,4,5]`，不是变量序号 `[0,1,2,3,4]`。

模块对象自身已核实的字段：`+0x04 type_count`、`+0x0C function_count`、`+0x1C export_count`、`+0x60 types`、`+0x70 functions`、`+0x90 exports`、`+0xD8 字符串池`、`+0xF0 子模块列表`、`+0xF8 runtime context`。未恢复字段不填猜测值。

### 5.8 指令验证器并非执行器

`0x7CC618(module, function, scratch_pointer, error_buffer, error_size)` 遍历函数体，`0x7E082C` 取 opcode，`0x7E0834` 保存到混淆状态区后分发。第三参数在探针中为分配的临时缓冲指针，不能照抄其他 WAMR 版本的 `cur_func_idx` 原型；缓冲完整语义仍待恢复。

验证器维护值类型栈和控制块栈，尚未执行算术或业务逻辑。主要辅助函数：

| 地址 | 已确认职责 |
|---|---|
| `0x80F158` | 压入 56 字节控制块记录，保存块种类、类型、起始位置和进入时栈深，维护最大块深度 |
| `0x80F374` | 检查栈顶类型及可用 cell 数；i64/f64 检查两个 cell |
| `0x80F4BC` | 扩展类型栈容量 |
| `0x80F968` | 按值类型压入一个或两个 cell |
| `0x8102C4` | 按输入数量/输入类型执行类型出栈，再压入结果类型；用于多种数值指令的签名验证 |
| `0x80F618` | 结束控制块时检查结果类型及相对栈深，处理不可达路径的多态栈 |
| `0x80FA74` | 弹出控制块，检查控制栈非空 |
| `0x80FAF8` | 读取 branch depth，寻找目标控制块，并核对分支携带值；loop 使用参数类型，其他块使用结果类型 |
| `0x80FFD8` | 通用有符号/无符号 LEB 读取，检查位宽、长度和边界 |

控制块种类实参已观察到 function=3、block=0、loop=1。const42 的最大类型栈为 1 cell、最大控制块深度为 1；额外嵌套一个空 block/loop 后最大深度为 2。验证成功时写回函数对象，失败则让上层加载失败并清理。

### 5.9 已恢复的函数体 opcode 与初始化表达式例外

以下映射由合法/非法组合、立即数消费位置、类型栈和控制块行为共同确认；完整 opcode 表仍未恢复，数值运算不能仅根据相同类型签名区分 add/sub 等语义。

| 语义 | 标准字节 | 私有函数体字节 | 证据 |
|---|---|---|---|
| unreachable | `00` | `67` | 无返回值入栈也可结束有结果函数；后续采用不可达多态栈 |
| nop | `01` | `FE` | 保持栈；有结果函数缺少结果仍失败 |
| block | `02` | `65` | 读取 blocktype，压入 kind=0，两个 end 正确退栈 |
| loop | `03` | `7A` | 同上但压入 kind=1 |
| end | `0B` | `B2` | 256 个单字节 void 函数体中唯一完整通过的字节；触发块结果检查/退栈 |
| return | `0F` | `91` | void 可通过；i32 缺少结果时栈空失败，有结果时通过 |
| local.get | `20` | `3D` | 校验局部索引，按局部类型入栈，并执行下面的快速指令重写 |
| i32.const | `41` | `4C` | 32 位 signed LEB；42、-1、128 均通过 |
| i64.const | `42` | `BF` | 64 位 signed LEB，i64 返回类型探针通过 |
| f32.const | `43` | `D0` | 消费 4 字节立即数，f32 结果探针通过 |
| f64.const | `44` | `8A` | 消费 8 字节立即数，f64 结果探针通过 |

**并非全模块统一替换 opcode**。`0x810570` 专门解析 global/element/data 的初始化表达式，仍接受标准 `23`（global.get）、`41/42/43/44`（数值常量），以标准 `0B` 结束。global 的 `41 2A 0B` 通过，换成函数体编码 `4C 2A B2` 报 `error_6010`；element/data 的标准 offset 表达式也通过。

名称同样依上下文区分：import/export 走 `0x8108B8` XOR 解码，Custom section 名称走 `0x810AFC` 直接验证 UTF-8。明文 Custom 名称 x 通过，编码成 `D3` 则报 `error_6009`。不能对所有字符串统一 XOR。

### 5.10 装载时会原地生成内部快速指令

不是所有指令在校验后都保持文件中的编码。`local.get` 在可使用紧凑 cell 偏移时：

```text
输入：3D <local_index:uleb32>
输出：66 <cell_offset | width_flag:u8> ...
```

`0x7FC8B4` 向原 buffer 写 `0x66`，`0x7F7F68` 改写立即数。实测：

- i32 参数 0：`3D 00 → 66 00`。
- i64 参数 0：`3D 00 → 66 80`，高位表示两 cell 宽度。
- 参数 `[i32,i64,i32]` 的索引 2：`3D 02 → 66 03`，立即数变为 cell 偏移 3。
- 129 个 i32 locals 的索引 128：`3D 80 01` 通过且保持原字节，不使用该紧凑形式。
- 将 `66 00` 直接作为磁盘输入再次加载会失败，说明它属于加载器生成的内部形式。

因此抓取时必须同时区分 **reader 返回的原始 buffer** 与 **prepare 之后的 buffer**。函数 code 指针仍指向原 buffer，加载器没有为上述函数另拷贝指令流。转换到标准 WASM 时，应解析指令及立即数边界，按上下文逆映射；不能对整块数据逐字节替换，更不能将 prepare 后的内存直接当作磁盘格式。

### 5.11 最小成功模块与校验边界

以下完整 34 字节模块导出 f，函数为 `() -> i32`，返回 42：

```text
00 45 4C 46 01 00 00 00   ; header
12 05 01 60 00 01 7F      ; type
16 02 01 00               ; function
1F 05 01 01 CD 00 00      ; export，CD XOR AB = 'f'
22 06 01 04 00 4C 2A B2   ; code: count=1, body_size=4, locals=0
```

`artifacts/emu_out/wasm_code_audit/private_const42.bin` 为该合成输入；原始 ELF 上的依赖加载入口返回非空模块，`0x812FDC(module,0,8192,0,error,512)` 也返回非空实例。**这里验证到实例化成功，尚未调用该实例得到数值 42；真实业务模块也没有提取。**

| 对照输入 | 观察结果 |
|---|---|
| function/code 数量不等、单边缺失 | `error_6025` |
| type index 越界 | `error_6015` |
| body_size=0 或超出 Code section | `error_6026` |
| locals 累加 uint32 溢出 | `error_6027` |
| 非法 local type | `error_6029` |
| local.get 索引越界 | `unknown local` |
| end 时缺少结果或多余结果 | `error_6042` |
| 函数没有 end | `error_6056` |
| const 的 LEB 截断 | `unexpected end of sec. or func.` |
| 已完成函数的 end 后额外一个 end | 此合成输入被接受；额外字节未进入 opcode fetch |
| 声明的函数体之后、Code payload 内额外零字节 | 此合成输入被接受 |

最后两项意味着不能默认它做了标准验证器的全部精确耗尽检查；不能从这两个最小输入推断任意尾随内容都允许。

证据目录 `artifacts/emu_out/wasm_code_audit/`：`code_probe.json`（513 个 opcode 控制输入）、`layout_probe.json`（37 个结构输入）、`semantics_probe.json`（93 个语义输入）、`preprocess_probe.json`（16 个重写/上下文输入）、`lifecycle_probe.json`（6 个生命周期/边界输入）。对应同名主题的 `artifacts/scripts/probe_wasm_*.py` 可重放。报告保留输入、读取 PC、函数调用参数、内存快照及指令写入 PC；探针不修改解析器机器码，宿主 reader/分配器/错误格式化使用 shim。 665 个输入中 664 个完成返回；`local_cells_overflow` 在 5,000,000 条指令预算内未返回，保留为未完成实验，不将其解释成解析器拒绝。

上游仅作结构对照，不据此推定二进制完全等同于某版 WAMR：[WAMR-1.1.2 loader](https://github.com/bytecodealliance/wasm-micro-runtime/blob/WAMR-1.1.2/core/iwasm/interpreter/wasm_loader.c)。本样本的函数字段、prepare 第三参数及尾随字节接受行为已有具体差异。

## 6. Lua 启动脚本、下发任务与结果回传（2026-11-26）

**已区分两条 Lua 下发链：`__p__` 任务调度器和 `__c__` 配置脚本加载器。** `__p__` 内嵌包含 main 与 utils.json，共 25 个 Proto、1,155 条指令，负责 pull_ramos 申请任务及 push_banks 汇报；本次匿名运行返回 -100，未取得该链任务体。另已从 `__c__` 的 CDN 下载中抓到、解密并分析 281 字节的真实脚本，内容是包名/时间及固定状态标记，见 §6.6。不能将两条链、WASM 模块或宿主全部采集能力混为一谈，也不能据此声称 x-mini 算法由 Lua 实现。

可读语义恢复：[bootstrap.main.recovered.lua](../artifacts/emu_out/lua_audit/bootstrap.main.recovered.lua)。它依据真实常量、局部变量、upvalue、指令和离线执行重建，**不是原始源码**。完整的 [Proto 数据](../artifacts/emu_out/lua_audit/protos.json) 与 [指令列表](../artifacts/emu_out/lua_audit/bootstrap.disasm.txt) 可逐段复核。

### 6.1 从 ELF 中恢复实际启动包

```text
init_array: 0x159E20
  → 0x527D44：从 rodata 0x11813C 复制 12,792 字节到临时缓冲
  → 分配 12,787 字节，0x5F69F4 复制对应长度
  → 0x167EBC 原地变换 12,787 字节
  → 指针缓存到 0x8E17A0，再写入 0x8E1788
```

`0x527D44` 虽接收来自 `qword_8E1000` 的参数，但恢复出的内容不依赖额外外部 key：直接执行原始函数即返回完整载荷。旧模拟未完成此项是指令预算问题；不是缺少 JNI_OnLoad 或真机状态。输出 [bootstrap.decoded.bin](../artifacts/emu_out/lua_audit/bootstrap.decoded.bin) 长度 12,787，SHA-256=`a3eb82eb9e984a389b9900bed6b28ab5be51c603ec4508a03595a2d435e127d2`。工厂探针记录见 [bootstrap_probe.json](../artifacts/emu_out/lua_audit/bootstrap_probe.json)。

### 6.2 宿主装载路径与私有格式

`0x530230` 创建/取得 Lua state（`0x71264C`），将 `0x52F8AC` 作为 C closure 经保护调用执行。已见上游调用点 `0x2ACD34/0x2B3ED4`，分别属于 `0x2ABE40/0x2B33E4`；更上游 Java command/业务调度条件仍待完整对应。

`0x52F8AC` 注册标准库（`0x756734`）、Java 桥（`0x57C294`）、crypt（`0x54B094`）、额外模块（`0x55218C`）及 hybrid（`0x54FE30`），读取启动缓冲与长度，以 `__p__` 为 chunk name：

```text
0x52FC50 → 0x710FA4(L, buffer, size, "__p__")
    → 0x60231C(L, reader=0x713850, reader_context, name, check_ok)
    → 0x62206C → 0x623C14 → 私有模块/Proto 装载
加载成功后 → 0x527DC0 → 0x601364 保护执行
```

另有 `0x540D5C/0x545AA8` 两个宿主加载点；Lua 全局 `load` 的实现为 `0x7189DC`，在 `0x718F88` 也调用同一个 `0x710FA4`。因此下发任务的 `load(code,id)` 继续走此私有加载机制。

**它不是可以直接交给标准 luac/unluac 的文件。** 解码后以 `02 01 01 1C BB...` 开始，没有标准 `1B 4C 75 61` 头。已核实：

- `0x710FA4` 对末尾四字节之前的内容做 SHA-256（`0x5E5000/0x5E5110/0x5E5FEC`），再调用 `0x63589C(digest,32,payload_length)` 得到 uint32，与末尾四字节比较，并把结果传给底层加载函数。Python 独立复算为 `0xD02B3842`，与末尾 `42 38 2B D0` 完全一致。这是校验值，不是加密 key。
- 字符串在私有加载器内另做 `decoded[i] = encoded[i] XOR ((0x55-i)&0xFF)`，例如 `require`；标量变换点 `0x641DEC`、向量变换点 `0x6413FC/0x641F84`。
- 加载后的每条指令仍为 32 位，但 opcode 位于高字节，操作码也经过重排。例如 `0x72=CALL`、`0xA2=MOVE`、`0x4A=GETTABUP`、`0x28=GETFIELD`；不能按标准 Lua 5.4 的低 7 位 opcode 解码。
- Lua 的对象字段也重排。当前 Proto：`+0x30 sizecode`、`+0x80 code`、`+0x40 constants`、`+0x58 sizek`、`+0x50 children`、`+0x88 child_count`、`+0x60 locals`、`+0x8C local_count`、`+0x18 upvalues`、`+0x6C upvalue_count`。LocVar 与 Upvaldesc 均为 24 字节，已逐项关联到真实变量名。

来源对照仅用于识别家族与差异：[Lua 5.4 lundump](https://www.lua.org/source/5.4/lundump.c.html)、[对象定义](https://www.lua.org/source/5.4/lobject.h.html)、[标准 opcode 布局](https://www.lua.org/source/5.4/lopcodes.h.html)。未确定精确上游补丁版本，也未完成通用格式转换器。

### 6.3 main 的业务行为

1. `require("utils.json")`，根据 `hybrid.build` 选择 host：0 为 `https://edith.beta.xiaohongshu.com`，1 为 `https://edith.sit.xiaohongshu.com`，其余为 `https://edith.xiaohongshu.com`。宿主 `0x54FE30` 写入的 build 值为 2。
2. 调用 `crypt.rsa_make_key(1024)`、`rsa:encode_public_key()`、`crypt.generate_key()`。这里的 1024 是原始 VM 实际传给 RSA 桥的参数。AES 模式、密钥材料生成方式和 wire framing 尚未在本轮完整恢复，不根据名字推定其安全性或随机性。
3. `hybrid.inChina()` 为 false 时退出；满足条件后调用 `requestHttp(HOST.."/api/sns/v1/paddles/pull_ramos", false, "application/json", body)`。body 中 `x=base64_encode(aes(rsa_public_key,aes_key,true))`，`i=base64_encode(aes(json.encode({x1=hybrid.process_name}),aes_key,true))`。r19 的同次签名调用及 Java `y1.a` 现已确认 false 分支为 POST、true 为 GET；i 是加密的进程信息，不是会话 ID。
4. 请求失败、响应为空或缺少 `json.decode(response).data.d` 时返回。对 `data.d` 做 Base64 解码、`rsa:decrypt`，然后 JSON 解码得到任务集合。脚本未单独检查 RSA decrypt 返回的成功布尔值再进行 JSON 解码。
5. 遍历每项 `payload_info`：`i` 是任务 ID，`u` 是下载地址，`k` 是 Base64 编码的任务密钥材料。调用 `requestHttp(payload_info.u,true)`，再以 `pcall(crypt.aes_decrypt,response,base64_decode(k),true)` 解开任务体；成功后执行 `load(code,tostring(i))`。
6. 对加载得到的函数执行 `pcall(func,payload)`，将结果、错误、日志和完成状态留在 payload 中。任务可以同步完成，也可以保留回调以后调用 `work_done`；“函数正常返回”本身不等于工作完成。
7. 全部任务完成且主循环结束后，将整个结果表 JSON 编码，调用 `crypt.aes(...,aes_key,true)` 与 Base64 编码，作为 `{i=...}` 请求 `HOST.."/api/sns/v1/paddles/push_banks"`。回传前再次检查 `inChina()`。

主函数指令范围（零起算 PC）：22–59 拉任务，67–88 解包任务列表，95–181 遍历任务，116–137 下载/解密，149–164 加载/执行，183–185 开启汇报并调用 report。

### 6.4 传给下发脚本的接口与完成条件

每个任务初始对象为 `{v=true,l={},r="",s=true,e="",id=tostring(i)}`，并附加两个函数：

| 字段/接口 | 已恢复的含义 |
|---|---|
| `v` | 下载/解密/加载是否有效；执行后改为 `pcall(func,payload)` 的成功值 |
| `s` | 任务自身报告的工作状态，初始 true；`work_done` 第三参数省略时默认 true |
| `r` | 任务结果，由 `work_done(result,work_success)` 写入 |
| `e` | 错误文本，如 `request failed`、`decrypt failed`、`invalid bytecode` 或 pcall 捕获的异常 |
| `l` | 日志数组；`payload:trace(fmt,...)` 先 `string.format` 再 `table.insert` |
| `id` | 执行期间的任务 ID；完成回调清除此字段 |
| `payload:work_done(result,work_success)` | 写 r/s，清除 id/trace/work_done，完成计数加一，尝试汇报 |

`context_whole_count` 只在任务成功加载、即将执行时增加；下载/解密/加载失败的项会记录失败结果，但不计入待完成任务。执行 pcall 异常时增加完成计数并清除函数字段。主循环结束设置 `ready_for_report=true`；report 在未 ready 或 `whole_count > done_count` 时返回 false。开始汇报后先将 ready 清为 false，避免后续重复回调直接重复发送。

**实际意义**：这是可由服务端分配任务、允许异步完成的 Lua 执行框架。启动脚本本身明确传入的进程信息只有 `hybrid.process_name`（字段 x1）；具体二阶段脚本采集哪些字段、执行哪些检测，必须取得 `u` 对应载荷或捕获 `load` 的 code 才能继续确认。

### 6.5 标准库、宿主能力与验证边界

`utils.json` 有 19 个子函数，常量 `_version="0.1.2"`，包含 encode/decode、转义、Unicode、数组/对象解析和类型检查；是辅助序列化模块，不是第二份风控规则。main 有 4 个子函数：get_host、report、trace、work_done。

初始化后的注册表已经与函数地址对应：[inventory.json](../artifacts/emu_out/lua_audit/inventory.json)。crypt 表始于 `0x8E1BE0`；hybrid 表始于 `0x8E1DA8`，含 `startActivity@0x54B22C`、`getContext@0x54C560`、`sendBroadcast@0x54CC74`、`requestHttp@0x54D9C8`、`unix_million@0x54F230`、`inChina@0x54F5F4`；Java 桥表始于 `0x8E2078`，含 use/proxy/import 和对象/数组转换。**这些表证明能力存在，不证明内嵌 main 调用了所有能力。**

原始 ELF 上完成两类验证：

- 原始 Lua state 创建与启动包加载均成功，`0x710FA4` 返回 0。见 [load_probe.json](../artifacts/emu_out/lua_audit/load_probe.json)，堆快照可重放 Proto 提取。
- 原始 VM 执行恢复出的真实 main 与 utils.json；HTTP/加密使用明确的离线替身，后续任务函数使用合成 Lua closure。六组全部正常返回：空任务列表、下载失败、解密返回 nil、load 返回 nil、任务返回但不回调、任务调用 work_done。前四组和最后一组到达 push_banks；**不回调组没有回传**。见 [execution_probe.json](../artifacts/emu_out/lua_audit/execution_probe.json)。成功合成任务的回传明文为 `{"42":{"s":true,"r":"","v":true,"e":"","l":[]}}`；实际服务端任务、真实密码运算和真机 Java 行为均未在这些测试中执行。

复现顺序：`probe_tiny_lua_inventory.py` → `probe_tiny_lua_payload.py` → `probe_tiny_lua_load.py` → `extract_tiny_lua_protos.py` → `probe_tiny_lua_execution.py`，均在 `artifacts/scripts/`。原始 ELF SHA-256 与 §1 一致；没有改动 native 指令、导出 ELF 或 IDB。可读 Lua 是分析产物，不是可直接替换到 APK 中的源码。

### 6.6 真机抓取：匿名可下载的 `__c__` CDN Lua（2026-11-26）

独立结论与产物索引见 [libtiny 下发 Lua 脚本抓取与行为结论](lua-script-capture.md)。本节保留详细抓取和验证证据。

**已取得真实下发字节码，并恢复完整的默认探针行为。** 这条链与 `__p__/pull_ramos` 使用不同 Lua state。用户确认测试机从未登录；不能把另一接口的“登录已过期”文案解释成用户曾登录，也不能据此推断所有 Lua 下发都要求登录。

#### 抓取与格式证据

设备为 Pixel 4/ARM64，安装的 libtiny.so SHA-256 与 §6.1 原始 ELF 一致。Frida 16.6.5 通过设备 loopback `127.0.0.1:47291` 及 adb forwarding 观察，未使用反检测绕过。先 attach PID 5685 检查内存；Frida spawn 接口超时且未重启原进程，随后通过 Android 正常启动并立即 attach，PID 28555，在 libtiny 加载后、Lua state 创建前安装观察点。85 秒观察窗口内进程存活，结束后正常 detach。

[真实事件流](../artifacts/runtime/lua_capture/normal_launch/events.jsonl)记录：

```text
libtiny+0x540D5C → 0x710FA4(Lc, 3028 bytes, "__c__") → status=0
    crypt.aes_decrypt → 118-byte CDN URL
    hybrid.requestHttp(url, true, 1) → 288-byte encrypted body
    crypt.aes_decrypt → 281-byte private Lua bytecode
    libtiny+0x718F88 → 0x710FA4(Lc, 281 bytes, code-as-default-name) → status=0

libtiny+0x52FC50 → 0x710FA4(Lp, 12787 bytes, "__p__") → status=0
    POST pull_ramos → {"code":-100,"success":false,"msg":"登录已过期","data":{}}
    缺少 data.d，启动脚本返回；该链没有下载/加载任务
```

事件中的 caller 是返回地址，分别为 `0x540D60/0x718F8C/0x52FC54`，比 BL 指令地址大 4。CDN 脚本调用 `load(code)` 未传文本名称，Lua 将二进制 code 作为默认名称；日志 `<invalid>` 是 UTF-8 名称解码失败，**不是字节码加载失败**。

CDN 地址路径为 `cgljdhvyzxm.xhscdn.com/c/aa9175f59340c20efc623521dc616ad5.enc`，实际请求含 sign/t 查询参数，完整值保留在本地事件证据。导出文件和哈希见 [manifest](../artifacts/runtime/lua_capture/recovered/manifest.json)：

| 产物 | 长度 | SHA-256 |
|---|---:|---|
| [__c__ 启动字节码](../artifacts/runtime/lua_capture/recovered/cdn.bootstrap.decoded.bin) | 3,028 | `4d90ba51bce2382bdc8fc656b2b53c70c8723d03885236477af2e9d95957f749` |
| [CDN 原始响应密文](../artifacts/runtime/lua_capture/recovered/cdn.default.encrypted.bin) | 288 | `cc6fee66048f56bfa3f2adb9048c43133b3917949933c3597d5c823bde8f3a71` |
| [CDN 解密字节码](../artifacts/runtime/lua_capture/recovered/cdn.default.decoded.bin) | 281 | `fb23d4dd4adc2639abd50ba852095fd761d81395dba6a19630c422e3648aa094` |

281 字节载荷开头为 `01 01 01 07 17...`，沿用 §6.2 的私有加载器和校验算法；末尾 `38 3E BB 29` 独立复算匹配 `0x29BB3E38`。它是 Lua 字节码，不是 WASM，也不是普通 luac 文件。其完整字节串 MD5 为 `aa9175f59340c20efc623521dc616ad5`，与下载文件名一致。

本次 32 字节密钥材料由 `base64_decode(remote_enc_key)` 得到；前 16 字节为 AES-128 key，后 16 字节为 CBC IV，PKCS#7 padding。对加密 URL 和 288 字节响应分别独立解密，均与真机捕获的 118/281 字节明文逐字节一致。此结论限于该链该样本，不推广到所有宿主 AES 用法或密钥生成方式。

#### 脚本具体采集什么

完整脚本只有 **1 个 Proto、23 条指令、13 个常量，无子函数**。已导出 [Proto](../artifacts/runtime/lua_capture/recovered/cdn.default.proto.json)、[可读语义恢复](../artifacts/runtime/lua_capture/recovered/cdn.default.recovered.lua)，核心等价于：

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

**实际采集只有应用包名和秒级时间。** 没有枚举已安装应用、读取设备 ID/位置/联系人、读取传感器，也没有 root、Frida、Xposed、模拟器或调试器检测代码。`android_default_ok` 是固定字符串，不代表执行过完整环境检测后判定设备安全。这只是本次下发版本，不能用来排除其他任务、宿主 native 或其他配置脚本具有检测能力。

#### 外层 `__c__` 的工作和字段

`__c__` 启动包有 main 加 5 个子函数。其变参为 `time, enc_link, enc_key, script_b64`，优先执行非空内联 Base64 脚本；否则尝试加密 URL 的远程脚本。远程路径为 `base64_decode(enc_key)` → 校验长度 → Base64/AES 解 URL → GET → AES 解代码 → `load` → `pcall(chunk,time,enc_link,enc_key,script_b64)`。编译和执行分别在 pcall 保护内，错误状态包括 `enc_key_bad/enc_url_decrypt_fail/enc_http_fail/enc_payload_decrypt_fail/enc_load_fail/enc_compile_error/enc_run_error/enc_run_nil`；没有可用输入时返回 `no_delivery`。

编译后的函数缓存在 Lua 全局 `remote_chunk`，同时记录 `remote_link/remote_enc_key/remote_hash`；相同链接和密钥再次执行时可复用。内联分支对应 `script_chunk/script_key/script_hash`。**已确认的缓存是 Lua 内存缓存，不等于文件缓存。** 下载函数返回表时由 stamp_result 原地补字段；返回字符串时另返回 metadata 表。

真机 [结果表](../artifacts/runtime/lua_capture/recovered/cdn.default.result.json) 与字段归属：

| 字段 | 本次值/含义 | 来源 |
|---|---|---|
| x9 | `com.xingin.xhs`，当前 Context 包名 | CDN 脚本 |
| x8 | `1795675274`，`os.time()` 秒级时间 | CDN 脚本 |
| x6 | `android_default_ok`，固定状态标记 | CDN 脚本 |
| x7 | `android_default_v1`，固定版本标记 | CDN 脚本 |
| x3 | `1795675274473`，调用方传入的毫秒时间 | `__c__` 补齐 |
| x4 | `1795675306450`，时间与进程内计数混合值 | `__c__` 补齐 |
| x5 | 脚本指纹；`hex_encode(md5(code))` | `__c__` 标记 |
| xv | `8`，加载器 SCRIPT_VERSION | `__c__` 标记 |

补字段只在 x3/x4 为 nil 时进行，x5/xv 则覆盖赋值。`t=(t or -1)+1`；`x4=(((t+((-time)&4095)+time)~time)+time)`，本次 t=0。该值不是额外传感器数据。此构建 `crypt.md5` 返回 32 字节大写 ASCII 摘要，再 hex_encode，因此 x5 是 64 字符 `414139...4435`；解回 ASCII 得 `AA9175F59340C20EFC623521DC616AD5`。算法与真机值、离线两个计数/时间案例一致。辅助函数语义见 [metadata 恢复](../artifacts/runtime/lua_capture/recovered/cdn.metadata.recovered.lua)。**已确认生成结果表；宿主后续消费及其进入哪个最终网络上报字段尚未闭环，不能直接套用 `__p__` 的 push_banks 路径。**

#### 缓存、验证及限制

- 读取主进程已存活的 `__p__` state：555 个 GC 对象、25 个 Proto，与之前启动包在去掉地址后结构完全一致；无该链任务函数。[比对证据](../artifacts/runtime/lua_capture/live_gc/bootstrap_comparison.json)。这不是对进程整个历史的证明。
- 新启动的 `__c__` state 中恢复了 371 个 GC 对象、7 个 Proto（加载器 6 + CDN 脚本 1）、最终结果及 remote_chunk 缓存。使用 `L+184 → global_state`、`global_state+1400 → allgc`、`GCObject+8 → next`、`+16 → tag` 遍历；进程未暂停，属于非原子快照，已用独立运行捕获及原始 VM 校验相互印证。
- 检查 app cache/jcaches 的 578 个文件及其中 2,186 个 ZIP 成员，共约 26.5 MB 展开字节；未命中 Lua 标记、任务字符串或完整私有校验包。[缓存扫描记录](../artifacts/runtime/lua_capture/cache_scan.json)。MMKV/shared_prefs 的 paddles 命中是其他接口配置，未找到本次链接/密钥明文。几个 `.catch` 属于极光推送，不应误认为 Tiny 脚本。该扫描不能排除其他位置或未知加密格式的缓存。
- [原始 VM 验证](../artifacts/runtime/lua_capture/offline_cdn/execution.json)：真实 281 字节指令执行两次，改变包名和秒级时间后仅 x9/x8 随之改变；再执行真实 `__c__` 两次，得到与真机一致的完整字段，第二次复用函数、不再请求 HTTP。Android/time/HTTP 和 crypt 回调为明确的离线替身；密码结果另用捕获的 key/cipher 独立校验。原始 native crypt 在 TinyEmu 的不完整 C++ 环境发生 `0x50D0E4` 无效读，未将其当作成功验证。
- 可复用脚本：[capture_tiny_lua.py](../artifacts/scripts/capture_tiny_lua.py) / [JS](../artifacts/scripts/capture_tiny_lua.js)、[extract_tiny_lua_live.py](../artifacts/scripts/extract_tiny_lua_live.py)、[probe_tiny_cdn_lua.py](../artifacts/scripts/probe_tiny_cdn_lua.py)。导出的是原始字节码、密文、JSON 和可读语义恢复，没有修改 ELF 或导出 I64。`__p__` 真实任务仍未取得。

## 7. 继续分析的明确入口

1. 真实 reader 的具体函数地址及实际 buffer 来源仍未闭环；在 `0x8111A4` 调用前读取 X27、调用返回后读取 out buffer/size，是依赖模块的抓取点。顶层模块还应覆盖 `0x78F854` 入口，而非假设所有模块都走依赖 reader。
2. 从 `0x7CC618` 的私有指令分发及 `0x828438` 执行器继续补齐 opcode 语义，特别是同类型的数值运算、调用、内存指令和内部快速指令。转换必须区分函数体与初始化表达式、import/export 与 Custom 名称，以及装载前/后的 buffer。当前仅部分 opcode 已闭环，没有完整标准化转换器。
3. `libtinyd.so` 是正常 `7f ELF` 的 ARM64 文件，不能把整个文件直接当作本加载器要求的 `00 ELF` 模块。它是否藏有或生成真实载荷仍需单独证据。
4. Lua 已抓取并完整恢复 `__c__` 默认 CDN 脚本：包名、时间、固定标记，详见 §6.6。继续点为该结果表进入 native 后的最终消费/上报路径、enc_link/enc_key/script_b64 配置来源，以及 `__p__` 在自然获得有效任务列表时的任务载荷。保留 `0x710FA4` 与 `0x54A620` 抓取点；本次 `.enc` 已证明是 Lua，不再作为 WASM reader 的字节来源候选。
