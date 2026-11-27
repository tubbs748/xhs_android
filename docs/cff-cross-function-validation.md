# CFF 清理的跨函数验证

## 结论

后续进展：此前作为拒绝边界的 JNI_OnLoad 已补齐指令语义并完成清理，见 [JNI_OnLoad 的 CFF 清理与验证](cff-jni-onload-cleanup.md)。本文的四函数数据和拒绝记录保留为当轮实验结论。

沿用 [单函数清理实验](cff-single-function-cleanup.md) 的“入口上下文特化 → 分支目标唯一性证明 → 活跃性分析 → 重建控制流”方法，新增处理了 hex 编码、PKCS#7、AES-CBC 包装和 X25519 包装四个函数。四个函数共 62 条混淆 `BR` 清理为直接控制流，155 对正常调用与 8 对 canary 失败调用通过原始/清理后对照；正常输出同时与独立算法实现一致。

这说明方法可以复用于本库这类编码分发，并非只对 `sub_1668B8` 有效。但原来的单函数脚本不能原封不动处理所有函数：本次补全了返回调用语义、别名指令活跃性、条件索引读取和缺失 CFG 边发现。仍需提供函数范围和有证据支持的不变表项范围；目前不是任意 ARM64/OLLVM 的自动清理工具，也不能据此认定具体混淆器版本。

所有地址均为 ELF 虚拟地址，原始库 SHA-256：

```text
b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483
```

## 处理结果

每个成功案例独立导出一个完整 ELF，仅重定向该函数入口。四个文件不是累积修改版本，各自的新函数入口均为 `0x8ED000`，保留了原始库的其他函数。指令数为相应函数范围中的静态机器指令数，不是运行次数。

| 案例 | 原始范围，右开 | 指令数：原始 → 清理 | BR：原始 → 清理 | 清理后大小 | ELF |
|---|---|---:|---:|---:|---|
| hex 编码 | `50C2E4–50C3EC` | 66 → 57 | 2 → 0 | 228 B | [hex](../artifacts/emu_out/cff-family/hex/clean.elf) |
| PKCS#7 | `50F26C–50F978` | 451 → 124 | 34 → 0 | 496 B | [pkcs7](../artifacts/emu_out/cff-family/pkcs7/clean.elf) |
| AES-CBC 包装 | `510478–510960` | 314 → 88 | 21 → 0 | 352 B | [aes_wrapper](../artifacts/emu_out/cff-family/aes_wrapper/clean.elf) |
| X25519 包装 | `5E8E88–5E8F84` | 63 → 23 | 5 → 0 | 92 B | [x25519_wrapper](../artifacts/emu_out/cff-family/x25519_wrapper/clean.elf) |
| 原实验回归 | `1668B8–167344` | 675 → 188 | 41 → 0 | 752 B | [byte_transform](../artifacts/emu_out/cff-family/byte_transform/clean.elf) |

新引擎生成的 `byte_transform/clean.elf` 与原实验结果 SHA-256 完全相同：`1d3bbf092082e6f7890b1006c001bfb7009f9787df3f89860419cab285943a82`。本次没有重写算法以替代原始机器码。AES 与 X25519 只清理包装函数；密钥展开、块加密、椭圆曲线核心及 C++ string 辅助函数仍执行原库实现。

另外选择了两个边界案例，均没有导出伪装成功的 ELF：

| 案例 | 结果 | 含义 |
|---|---|---|
| `JNI_OnLoad [1B67F8,1B76CC)` | 当轮拒绝：`csinv`、`ldarb` 未建模 | 后续已解决，见 [JNI 清理实验](cff-jni-onload-cleanup.md) |
| `memcpy [5F69F4,5F6E54)` | 拒绝：没有间接 `BR` | 本轮以间接分发为目标的管线不适用；不能把普通复杂控制流都当成这种 CFF |

## 为什么这次需要扩展引擎

### 跨调用的状态必须遵守 ABI

原实验的目标函数没有正常返回的子调用，只需处理 `__stack_chk_fail`。新案例中有 `reserve`、`push_back`、AES 核心和 X25519 核心调用，不能把每个 `BL` 都视为结束，也不能假设调用后所有寄存器仍保持常量。

本次在调用后切块，保留 `BL/BLR`，把 X0–X18、X30、NZCV 的值保守视为未知，清空未知内存读的关联缓存，并保留被调用方应保存的寄存器上下文。活跃性把 X0–X8 和 SP 作为潜在调用输入，覆盖普通参数和 X8 隐式结果指针。只有已经确认的 `__stack_chk_fail(void)` 作为不返回调用。

这仍是当前整数指令族的模型，不包含任意 SIMD 参数、异常展开、特殊调用约定或完整调用副作用证明。将 X0–X8 都保留也会留下部分实际上无用的参数寄存器计算，属于有意的保守处理。

### 不能盲信反汇编器提供的读写集合

当前 Capstone 构建把 `0x50C328: CMP X21,#0` 的第一个操作数错误地报告为写入。这会让活跃性分析误删调用前保存输入长度的赋值，导致清理结果出错。

引擎对 `CMP/TST` 显式规定：寄存器操作数是读取，写入仅为 NZCV。`TST` 的分支条件当前只接受 EQ/NE，避免把其 C/V 标志误按减法比较建模。这个问题说明“求解出了跳转目标”还不足以保证后续死代码删除正确。

### 旧 BR 目标清单只能作为初始线索

旧 `tiny_repair.json` 在新案例中存在遗漏。引擎现在允许通过当前上下文证明新的函数内目标；发现后重建原始 CFG、重新计算活跃性、重新执行全部特化，不直接将新地址塞进已经求解完的图。

| 案例 | 旧清单完全缺失的 BR 站点 | 本次新增已证明边 |
|---|---:|---:|
| hex | 0 | 0 |
| PKCS#7 | 21 | 36 |
| AES 包装 | 3 | 7 |
| X25519 包装 | 1 | 1 |

“新增边”也包括旧清单已有某个目标、但遗漏另一个目标的情况，所以两列不是同一统计口径。X25519 新证明 `0x5E8F18 → 0x5E8F58`；旧清单缺失的 `0x5E8F54` 没有出现在本次入口可达的特化图中。生成图的全覆盖不等于原始地址范围中的每个块都执行过。

缺少后继清单的分支保守保留所有通用寄存器入口信息；每条接受的边仍要求可行条件下 `target != recovered_address` 为 UNSAT。目标多解、求解超时、目标越出函数或状态数量超限都会拒绝，不能从 trace 或旧清单里挑一个目标凑结果。

### 条件索引与不变内存需要精确区分

新案例包括条件选择后经 `UXTW/LSL` 缩放的表索引。引擎将地址表达式中的条件选择分配到各分支，保留“选择条件—索引—目标”的关联。

只折叠配置范围内、由 ELF `R_AARCH64_RELATIVE` 明确给出的 64 位表项。普通内存仍是未知值；同一块内相同地址和宽度的读取共享符号，写入或调用后失效。条件读取必须每个分支都属于不变表项，才允许作为可删除的常量加载。不能因为一个分支可解，就把另一个分支的未知内存访问删掉。

## 恢复出的业务结构

hex 函数的 X0/X1 是输入指针和长度，X8 是输出 C++ string 指针。清理后直接可见：清空结果、`reserve(2*n)`、逐字节取高低半字节、查字母表、两次 `push_back`。本函数本来只有两处间接分发，保留真实循环和调用后，指令数下降不大，这是合理结果。

hex 的字母表指针依赖本库初始化。单独调用未初始化的原始函数和清理后函数都会在空指针处失败。验证器实际执行原始初始化函数 `0x159C20`，由它写入 `0x8E0A40`；没有直接注入预期的十六进制字母表来掩盖初始化缺失。

PKCS#7 清理后可见 C++ string 短/长字符串长度选择、取余、计算填充长度、逐字节追加循环。本实验的有效块长范围为 1–255；原始实现涉及低 8 位块长，不能把这个范围外的输入直接按标准 PKCS#7 推导。

AES 包装清理后可见密钥展开调用、16 字节 IV 复制、string 短/长表示的长度和数据指针选择、CBC 调用。验证入口输入已填充，独立 Python 参考从原始明文完成填充和 CBC，再对比密文。本轮没有清理 AES 核心。

X25519 包装清理后保留真实的间接调用 `BLR`，调用核心后返回 0。`BR` 与 `BLR` 必须区别处理：这里的调用不能仅因为是间接形式就删除。核心范围从 `0x5E8F84` 开始，不属于本轮清理范围。

## 行为验证及覆盖范围

正常调用同时对照三者：原始机器码、清理后的机器码、独立算法实现。hex 用 Python 十六进制转换，PKCS#7 用填充公式，AES/X25519 使用项目 `algorithm` 中已有实现。原生被调用函数没有用算法 hook 替换；运行环境使用 TinyEmu 的 libc 等外部符号模拟。

| 案例 | 正常调用对数 | canary 失败对数 | 生成图节点覆盖 | 生成图边覆盖 |
|---|---:|---:|---:|---:|
| hex | 19 | 2 | 5/5 | 6/6 |
| PKCS#7 | 100 | 2 | 10/10 | 11/12 |
| AES 包装 | 28 | 2 | 6/6 | 6/6 |
| X25519 包装 | 8 | 2 | 3/3 | 2/2 |
| 原实验回归 | 10 | 2 | 14/14 | 19/19 |

使用加载基址 `0x400000` 和 `0x79B2E79000`，第二基址使用选定子集。测试包含空输入、不同长度、C++ string 短/长表示及其边界、hex 全部 256 个字节值、不同 key/IV，以及 X25519 全零公钥输入。AES 本轮仅测试 16 字节 key/IV 和整块数据，没有声称验证错误 key 长度等未覆盖的调用域。

每对正常调用检查：输出与参考一致，原始/清理后返回值一致，SP 和 X19–X29 保持，输入与边界保护字节保持，以及有序的非栈内存写入事件一致。对于 Unicorn 的 16 字节写事件回调只提供低 64 位的问题，额外比较所有写入范围的完整最终字节。

本轮不要求栈暂存区逐次写入值相同：代码搬迁会改变保存的 LR，死计算减少也可能改变随后被子函数保存的临时寄存器值。这与前一个无正常子调用的单函数实验采用的全内存写入比较口径不同。仍然检查 ABI、业务写入和 canary 失败路径，不能把本轮结果表述成所有栈写入完全相同。

canary 注入也不能按“最后一条偏移为 `0x28` 的 LDR”或“与 MRS 相同的寄存器”猜位置：AES 有其他结构体同偏移读取，PKCS#7 则在尾部换了 TLS 指针寄存器。验证器以运行时基址确认为 TLS，跳过首次保存、在第二次检查读取前修改 guard，并要求注入确实命中且两边都进入 `__stack_chk_fail`。

PKCS#7 唯一未覆盖边是 `0x8ED0A0 → 0x8ED0F0`，对应填充长度为零时跳过循环。在 `1 <= b <= 255`、正常字符串长度条件下，`pad = b - n % b` 属于 `[1,b]`，因此有效输入不会触发它。这是由业务输入域推导的解释；引擎没有完成跨块全局不可达证明，也没有删除该边。验证器只允许这个明确的覆盖缺口，其余节点或边遗漏会断言失败。

另有三个回归检查：移除共享块 `0x166EAC` 的 X6 上下文，必须拒绝非唯一目标；移除不变表项证据，必须拒绝非唯一目标；检查 `CMP X21,#0` 必须读取 X21、仅写 NZCV。结果见 [contract-validation.json](../artifacts/emu_out/cff-family/contract-validation.json)。

## IDA 验收

在独立 idalib 数据库中比较，关闭时不保存数据库。before 使用原始机器码，并补充已有及新证明的边元数据；after 使用导出的 ELF。两边都提供相同的目标函数原型和已知 string 辅助函数原型，因此这不是拿完全缺失 CFG 的结果来夸大效果。

| 案例 | 伪代码行数 before → after | switch 数 before → after | goto 数 before → after |
|---|---:|---:|---:|
| hex | 39 → 24 | 2 → 0 | 0 → 0 |
| PKCS#7 | 162 → 34 | 7 → 0 | 15 → 0 |
| AES 包装 | 141 → 60 | 4 → 0 | 9 → 0 |
| X25519 包装 | 24 → 6 | 1 → 0 | 0 → 0 |

四个清理后结果均没有 `JUMPOUT` 或内联汇编占位。hex 仍有全局表指针的 guessed-type 提示；X25519 仍有表指针和核心函数类型推断提示。PKCS#7/AES 没有 decompiler warning，但 AES 的未完善被调函数类型仍产生冗余转换和推断参数。恢复控制流不等于已经恢复全部类型或源代码；实际检查应同时看汇编和行为记录。

每个结果目录包含 `before-pseudo.c`、`after-pseudo.c`、`before-ida.json`、`after-ida.json`。直接打开 ELF 能读取新函数符号 `tiny_<原始地址>_cff_clean`；本实验辅助注入的 IDA 原型不保存在 ELF 中，因此用户新开数据库的 F5 排版及类型可能与导出的文本不同。

## 复现和证据文件

项目根目录执行：

```bash
.venv/bin/python artifacts/scripts/cff_family_experiment.py
.venv/bin/python artifacts/scripts/verify_cff_contracts.py
.venv/bin/python artifacts/scripts/verify_cff_family.py
.venv/bin/python -I artifacts/scripts/ida_cff_family_inspect.py hex before
.venv/bin/python -I artifacts/scripts/ida_cff_family_inspect.py hex after
```

最后两条的 `hex` 可替换为 `pkcs7`、`aes_wrapper` 或 `x25519_wrapper`。需要原始 ELF、旧 CFG 清单和现有 Python 环境；IDA 步骤需要可用的 IDA/Hex-Rays 授权。验证脚本使用断言，不能以 `python -O` 运行。

- [cff_engine.py](../artifacts/scripts/cff_engine.py)：边恢复、上下文特化、活跃性、机器码生成与 ELF 导出。
- [cff_family_experiment.py](../artifacts/scripts/cff_family_experiment.py)：范围、表项证据配置及批量实验入口。
- [verify_cff_family.py](../artifacts/scripts/verify_cff_family.py)：真实原生调用链的差分、独立参考及覆盖检查。
- [verify_cff_contracts.py](../artifacts/scripts/verify_cff_contracts.py)：证据缺失和别名活跃性反向检查。
- [ida_cff_family_inspect.py](../artifacts/scripts/ida_cff_family_inspect.py)：独立反编译验收。
- [build-summary.json](../artifacts/emu_out/cff-family/build-summary.json)：构建与拒绝原因；构建状态本身不表示行为验证通过。

各案例的 `validation.json` 才记录行为验收，通过 `output_sha256` 与 `build.json` 绑定。`specialized.json` 保存入口常量及目标证明信息，`cfg.json` 保存删除死计算后的图，`instruction-map.json` 保存保留下来的原指令到新地址映射，`clean.asm` 保存最终机器码反汇编。

## 给后续分析者的边界

迁移时先核对原始哈希、函数边界、表项不变性和调用语义，再让同一个引擎求解。不要根据伪代码外观补一个目标，也不要为了让脚本通过而忽略未支持指令、未知条件或验证断言。JNI 的 `CSINV/LDARB` 已在续篇补齐；其他未支持指令同样需要语义与验证闭环。

本轮没有处理动态修改的表、跨块复杂内存状态、自修改代码、多线程共享状态、SIMD/原子指令族或任意输入的形式化等价证明。对两个 ASLR 基址的实测也不等于任意基址证明。

输出 ELF 用于 IDA 分析：原始文件未覆盖，新代码位于新增 RX 区域，没有为搬迁代码重建 unwind/FDE，也未做完整 Android 装载、异常展开和全库真机回归。因此本轮交付的是经过函数级验证的分析副本，不能据此宣称已可作为生产替换库。
