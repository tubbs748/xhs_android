# JNI_OnLoad 的 CFF 清理与验证

## 结果与交付

在 [跨函数验证](cff-cross-function-validation.md) 的引擎中补全 `CSINV` 和 `LDARB` 后，已经清理 `JNI_OnLoad [0x1B67F8,0x1B76CC)` 的间接分发，并导出完整 ELF 分析副本。

| 项目 | 原始 | 清理后 |
|---|---:|---:|
| 函数机器指令数 | 949 | 428 |
| 函数代码大小 | 3,796 B | 1,712 B |
| 混淆 BR | 54 | 0 |
| IDA switch | 15 | 0 |
| IDA goto | 34 | 3 |
| IDA 伪代码行数 | 443 | 156 |
| IDA 警告 | 1 | 0 |

IDA 统计包含相同的已知类型和有证据支持的栈状态元数据。清理后没有 `JUMPOUT`、内联汇编占位或 SP 警告。剩余三个 `goto` 连接缓存初始化分支的共同出口，不再是编码状态分发；栈暂存、缓存指针的编码地址算术和真实间接调用仍有保留。因此结果是已恢复控制流的机器码，不是没有临时变量的原始源码。

- [分析 ELF](../artifacts/emu_out/cff-family/jni_onload/clean.elf)：新函数入口 `0x8ED000`，范围 `[0x8ED000,0x8ED6B0)`，符号 `tiny_1B67F8_cff_clean`。原始入口 `0x1B67F8` 跳到新函数。
- [最终汇编](../artifacts/emu_out/cff-family/jni_onload/clean.asm)、[清理后伪代码](../artifacts/emu_out/cff-family/jni_onload/after-pseudo.c)、[IDA 验收](../artifacts/emu_out/cff-family/jni_onload/after-ida.json)。
- [行为验证](../artifacts/emu_out/cff-family/jni_onload/validation.json)：162 对正常调用、4 对 canary 失败调用全部通过；25/25 个特化图节点、33/33 条边均有覆盖。
- [IDA 元数据加载脚本](../artifacts/scripts/ida_load_cff_jni.py)：打开上述 ELF 后通过 `File → Script file` 执行，补充 JNI 类型与已验证 SP 状态；不修改机器码，不要求交付 i64。

原始库保持不变，SHA-256：

```text
b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483
```

清理后 ELF SHA-256：

```text
a03aae141b9682fd0db27779479e26c2b0a31e0a085d85876efad7d02ee62dee
```

## CSINV 的语义与返回值选择

`CSINV Rd,Rn,Rm,cond` 在条件满足时选择 Rn，否则选择 Rm 的逐位取反。取反必须限定在指令的 32 或 64 位宽内；写 W 寄存器同时清零对应 X 寄存器高 32 位。它读取 NZCV，但不修改 NZCV。语义依据 [Arm 指令参考，CSINV](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab)。

引擎使用固定位宽 Z3 bit-vector：

```python
value = If(condition, first, ~second)
# 32 位结果写回通用寄存器时再零扩展至 64 位。
```

补全了 CMP 后所有 16 种条件编码，包括有符号溢出、负号位与 AL/NV；`TST` 后仍只接受当前已建模的 EQ/NE，其他未建模标志来源继续拒绝。实现没有把 `CSINV` 当成始终取反，也没有把条件真假颠倒。

样本中 `0x1B6DE4: CSINV W8,W8,WZR,NE` 搬到 `0x8ED5C0`。前面的布尔值来自 `RegisterNatives` 返回码是否等于零：注册成功时选择 `0x10006`，失败时选择 `~0` 的 32 位结果，即 `0xFFFFFFFF`（JNI_ERR）。这个条件选择是实际业务语义，应当保留。

独立小程序将引擎预测与 Unicorn 执行对比，覆盖 32/64 位、全部条件编码、相等/不等/符号边界等组合，共 192 例；同时检查结果零扩展和 NZCV 不变。见 [instruction-semantics.json](../artifacts/emu_out/cff-family/instruction-semantics.json)。

## LDARB 的语义与缓存 guard

`LDARB Wt,[Xn]` 读取一个字节，零扩展写回 Wt，并具有 acquire 内存顺序语义。仅把它按 `LDRB` 处理并允许删除或合并，会丢失同步语义。依据 [Arm 指令参考，LDARB](https://documentation-service.arm.com/static/6245c734b059dc5ff9a8bdab)。

本次处理规则是：读取值保持未知；不同 acquire 读取使用独立符号；读取前后使普通未知内存读缓存失效；即使结果寄存器不活跃也保留指令；导出时使用原始 `LDARB` 编码，不降级为普通加载。模型不进行跨线程弱内存证明，保留实际 acquire 指令是必要约束。

| 原始读取 | guard | 对应内容 | 清理后的读取 |
|---|---|---|---|
| `0x1B6FA4` | `0x8D2F00` | 类名 | `0x8ED0F4` |
| `0x1B6B74` | `0x8D2EF0` | 方法签名 | `0x8ED2E8` |
| `0x1B71D8` | `0x8D2EE0` | 方法名 | `0x8ED3E4`、`0x8ED5E8` |

原始三处读取变为四处静态指令，是共享块按入口上下文复制的结果。验证器逐项核对来源、实际 opcode 和字节，确认没有漏掉 acquire，也没有变成普通字节读。缓存值和 guard 本身没有作为不变常量折叠；可折叠的是指向这些对象的已重定位编码表槽。

语义检查还覆盖全部 256 个字节的零扩展、NZCV 不变、同地址连续两次 acquire 仍可得到不同值、以及结果被覆盖时不能删除 acquire。它们验证值语义和优化约束，不模拟 ARM 多核内存排序。

## 控制流恢复与栈调整

本函数使用 `0x859860..0x859918` 中 23 个 `R_AARCH64_RELATIVE` 表项。旧清单有 7 处 BR 没有任何后继，本轮另外证明了 22 条缺失边；每次发现新边后重建 CFG 和活跃性，再重新求解。最终得到 153 个入口上下文节点，经死计算删除和直线块合并后为 25 个节点。

不变性是明确的输入假设：只使用配置范围内的重定位表项，动态数据保持未知。验证期间检查原始和清理后执行均没有写入这些表项，不能把对本样本的结果推广为任意运行期表均不变。

除了控制流重建，还规范化了一个固定栈分配对：

```asm
; 原始 0x1B6D40 / 0x1B6D44
SUB X9, SP, #0x10
MOV SP, X9

; 清理后 0x8ED07C / 0x8ED080
SUB SP, SP, #0x10
MOV X9, SP
```

匹配条件要求两条原始指令相邻、位于同一个恢复后的块中，并严格核对立即数 SUB 与 MOV SP 的机器编码。指令对结束时 SP、X9 和 NZCV 相同，中间没有内存访问。64 组随机 SP/标志输入做了机器指令对照；`instruction-map.json` 中显式标记 `rewrite`，避免将其描述成逐条原字节复制。此规则也匹配此前 AES 包装的同类指令对，其行为与 IDA 回归重新通过。

## JNI 行为验证

验证直接执行原始与清理后机器码。JavaVM/JNIEnv 以显式函数表模拟；字符串工厂 `0x1B99EC/0x1B9904/0x1B9980`、guard acquire `0x152BB8`、guard release `0x152CEC` 都执行原库实现，没有替换成预设字符串或固定返回值。外部 libc/pthread 等服务仍由 TinyEmu 环境模拟。

本轮发现本函数在完成 ELF 重定位后即可执行这条注册链，不需要运行全部 init_array。测试使用 `initialize=False` 的隔离环境，避免沿用旧全量 init 探针中某个构造函数失败后继续的状态。这不表示 Android 装载器可以省略构造函数，也不表示整个库已完成初始化。

每个基址 `0x400000`、`0x79B2E79000` 分别执行 81 对正常调用：

- 全新冷缓存成功一次，随后同一实例热缓存重复成功一次。
- 三个 guard 的全部 8 种冷热组合，分别执行 9 种 JNI 服务结果：成功；GetEnv 返回 -1、-2、+1；FindClass 返回 NULL；RegisterNatives 返回 -1、+1、INT_MIN；GetJavaVM 返回 -1 但仍写入有效 VM 指针。
- 三个 guard 分别模拟其他线程提前发布完成状态，以及三个 guard 都提前发布，共 4 对。
- 3 对 ABI 压力用例：在 JNI 服务返回前破坏 X1–X17 与 NZCV，分别验证成功、GetEnv 失败、注册失败；保留 Android 的 X18 与被调用方保存寄存器。

提前发布用例先持有真实工厂生成的有效缓存指针，让 LDARB 读取未完成状态，再在进入原始 guard-acquire 函数时写入完成位。原始 guard 代码自行读到完成位并返回零，覆盖“检查时未初始化，但拿锁时已完成”的路径。没有伪造 guard 函数的返回值；该测试是受控交错，不代表真实多线程或弱内存模型验证。

另外每个基址各执行成功路径、GetEnv 失败路径的 canary 破坏，共 4 对，均进入 `__stack_chk_fail`。注入点由实际 TLS 地址和第二次 guard 读取确认，要求注入确实命中。

对照项目包括：

- 返回码与独立 JNI 契约预期；GetEnv、GetJavaVM、FindClass、RegisterNatives 的调用顺序和实际参数。
- 注册类为 `com/xingin/tiny/internal/t`，唯一方法为 `a`，签名为 `(I[Ljava/lang/Object;)Ljava/lang/Object;`，native 地址为 `base + 0x186B28`。
- 成功返回 `0x10006`；GetEnv 非零、FindClass NULL、RegisterNatives 非零返回 32 位 `-1`。
- `0x8E29A0` 保存 GetJavaVM 输出指针；样本不检查该调用返回码，带有效输出的失败返回测试确认这一点。
- SP、X18–X29 的返回保持；原始/清理后的工厂调用顺序一致。
- 有序非栈内存写入事件与所有被写范围的最终字节一致；缓存及 VM 全局状态一致。JNI 调用点通过地址映射归一化，未比较未定义的多余参数寄存器。
- 生成图全部节点、全部边以及全部 428 条指令都有执行覆盖。

栈暂存的每个写入值仍不要求相同，因为搬迁改变保存的 LR，去掉死计算也会影响不再使用的临时值；业务内存副作用、真实调用和 ABI 单独验证。

## IDA 的 SP 元数据

本次受限范围 idalib 分析出现了所有调用点 `get_spd()` 都为零的情况。仅消除 BR 或规范化上述 SUB/MOV，仍不足以让这次分析自动建立完整栈状态。没有通过关闭警告来验收。

验证器记录每条指令执行前相对入口 SP 的偏移；对清理后所有 428 条指令要求覆盖且观测值唯一，生成 [stack-states.json](../artifacts/emu_out/cff-family/jni_onload/stack-states.json)。在这组用例中，GetEnv 调用时为 `-0x190`，之后调用为 `-0x1A0`，返回恢复为零。IDA helper 根据该记录设置 SP 变化点，并绑定 ELF SHA-256；before 也使用其有唯一观测值的原始地址记录，保证比较口径一致。

因此“零警告”指的是加载已验证元数据后的 IDA 结果，不声称任意全新 IDB 在没有辅助信息时都会得到相同 F5。直接打开 ELF 后运行 [ida_load_cff_jni.py](../artifacts/scripts/ida_load_cff_jni.py) 可复现；它检查输入文件哈希和零 imagebase，安装已知类型与 SP 点，不改程序字节。该脚本在独立数据库中实测通过。

## 复现步骤

项目根目录使用现有 `.venv`，不要启用 Python 的 `-O`：

```bash
.venv/bin/python artifacts/scripts/cff_family_experiment.py jni_onload
.venv/bin/python artifacts/scripts/verify_cff_instruction_semantics.py
.venv/bin/python artifacts/scripts/verify_cff_jni.py
.venv/bin/python -I artifacts/scripts/ida_cff_family_inspect.py jni_onload before
.venv/bin/python -I artifacts/scripts/ida_cff_family_inspect.py jni_onload after
```

先运行行为验证再做 IDA 验收，因为后者消费哈希绑定的 SP 记录。引擎与配置分别在 [cff_engine.py](../artifacts/scripts/cff_engine.py)、[cff_family_experiment.py](../artifacts/scripts/cff_family_experiment.py)；验证入口为 [verify_cff_jni.py](../artifacts/scripts/verify_cff_jni.py)，指令语义检查为 [verify_cff_instruction_semantics.py](../artifacts/scripts/verify_cff_instruction_semantics.py)。

此前五个函数也重新构建并运行差分：165 对正常调用、10 对 canary 失败调用仍通过，原单函数 `byte_transform` 输出仍与初版逐字节一致。缺失 X6 上下文、缺失不变表项必须拒绝，以及 CMP 活跃性的反向检查继续通过。

## 限制

完成的是当前哈希下 JNI_OnLoad 的 CFF 清理和离线函数级验证。未验证 Android ART 真机装载、任意输入、任意线程调度或异常展开；不会将 RegisterNatives 的模拟成功等同于真实 ART 接受注册。导出 ELF 未重建新函数的 unwind/FDE，仍用于分析，原始库未覆盖。

本次补齐两种指令和固定 SP 规范化，扩大了引擎适用范围；遇到其他未建模指令、内存依赖或无法证明唯一的目标时仍应拒绝，不能因为 JNI 成功就自动批量覆盖整个库。
