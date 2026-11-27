# libtiny.so 间接跳转修复与 IDA 分析数据库

> 2026-11-25。原始输入：`artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so`。
> 原始 SHA-256：`b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`。

## 独立 ELF 交付

用户随后要求 ELF 格式，交付 `artifacts/libtiny_fixed.elf`（14,524,048 字节，ARM64 ELF 共享库）。SHA-256：`13079d54046edf4d5f74b9c738b25451c23fd0633eb21d9aac8ddd53b5a93cc4`。

此文件由 `repair_tiny.py` 重新生成，6,597 处固定跳转和 56,746 处多目标分派被写入机器码；未知目标保留原 BR 回退，不需要 i64 元数据。与已通过初始化差分的 native guard ELF 逐字节一致，原始 SO 未覆盖。新增分派代码会影响伪代码可读性，因此不继承下面 i64 的“7 个函数无警告”验收结论。

本次全新导入 ELF 的全量自动分析运行超过 3 分钟仍未结束，已中止独立测试进程；未宣称 ELF 全量自动分析或 F5 验收通过。验证记录为 `artifacts/emu_out/tiny_fixed_elf_validation.json`。

复现：

```sh
.venv/bin/python -B artifacts/scripts/repair_tiny.py --output artifacts/libtiny_fixed.elf --report artifacts/emu_out/tiny_fixed_elf_export.json
```

## 使用入口

**打开 `artifacts/libtiny_ida.so.i64`。** 多目标 switch 和函数范围保存在数据库中；单独打开 SO 重新自动分析不会恢复同样的结果。当前 live IDA 会话也已应用修复。

| 产物 | 用途 |
|---|---|
| `artifacts/libtiny_ida.so.i64` | 保存后的分析数据库，首选入口 |
| `artifacts/libtiny_ida.so` | 只改已证明固定目标的分析用 ELF |
| `artifacts/elf/libtiny_before_cfg_fix.i64` | 本次修改前的 live 数据库备份 |
| `artifacts/emu_out/tiny_cfg_acceptance.json` | live 数据库全量元数据和关键函数反编译验收 |
| `artifacts/emu_out/tiny_cfg_saved_acceptance.json` | 独立打开已保存副本的读回验收 |
| `artifacts/emu_out/tiny_cfg_runtime_verify.json` | 本次原版/分析版初始化执行差分 |
| `artifacts/emu_out/cfg_pseudo_*.c` | 本次关键函数伪代码 |
| `artifacts/emu_out/tiny_repair.json` | 历史求解清单：源哈希、补丁原字节/新字节、目标集合和 FDE |

分析版 ELF SHA-256：`18f2ce2dca6a61acc47e8640df4a9d9b4b15a9c8fd77ce90cfa97e82e65a2f92`。本次按清单重建并校验该哈希，没有覆盖原始 ELF。

## 本次发现和处理

接手时的 live IDA 已有 `.tinyfix` native guard 补丁：原 BR 被改为跳到新增代码，新增代码保存寄存器/标志、逐个比较目标，再跳回原函数。这个版本可暴露一些控制流，但严重污染 Hex-Rays：`sub_1668B8` 有 222 个基本块、27,214 字符伪代码和 38 处 `__asm`；`JNI_OnLoad` 有 240 个基本块、33,354 字符及 SP 警告。

本次备份数据库后，移除该方案添加的函数尾块和 `.tinyfix` 段，把多目标站点恢复为原始 BR，安装用户定义的稀疏 switch，继续保留已证明的固定目标 BR → B。没有直接跳过中转块及其寄存器写入。

- **6,597** 处固定目标 BR → B。
- **56,746** 处 BR 安装用户 switch，共 **102,568** 条目标边。
- **4,594** 个有效 `.eh_frame` FDE 用于函数边界，拒绝零长度 FDE。
- 总计覆盖 **63,343 / 69,563（约 91.1%）** 个原始 BR 站点。
- **6,220** 个 BR 尚无已恢复目标，包含真实动态分派和未求解地址链；不能宣称全库完全去混淆。

switch 的 case 值是 BR 操作数的实际地址值，跳到原始直接目标，没有伪造 default。历史目标集合来自有限集合传播、代数求解和运行观测；观测不是穷尽证明，静态集合可能含保守的额外边。本次验证重放结果与清单一致，不声称重新证明所有目标。

`0x166940 → 0x166eac` 是可固定直连的示例。`0x166eb8` 则是共享中转站点，需保留六个目标，不能改成单条 B。详细编码链见 `05-libtiny-1668b8-indirect-jump.md`。

另修正 `sub_186AAC` 的虚假 13 参数类型：指令证据显示它在使用前自行定义参数寄存器，实际为无参数、返回字节指针的构造函数。

## 验证口径

元数据验收检查所有 FDE 范围及内部碎片函数、所有 switch 的寄存器/目标值/目标集合、实际 code xref、目标建码状态、全 `.text` 与分析 ELF 的字节一致性，并检查 `.tinyfix` 已移除。反编译检查覆盖 `0x1668b8`、`JNI_OnLoad`、`0x186aac`、`0x5f69f4` 和三个普通函数；具体结果以本次两个 `tiny_cfg_*acceptance.json` 为准。 两次验收均通过：FDE、switch、目标边失败数为 0；7 个关键函数均无反编译错误、警告、`JUMPOUT` 或 `__asm`。`sub_1668B8` 为 45 个基本块，`JNI_OnLoad` 为 57 个。

本次 Unicorn 差分固定每入口 2,000,000 指令，比较整个初始化链：

| 检查 | 结果 |
|---|---|
| 基本块地址序列 | 两版各 566,052 项，序列哈希相同 |
| 模拟内存写序列 | 两版各 259,081 项，地址/宽度/值序列哈希相同 |
| 初始化入口结果 | 89 项逐项相同，两版均 88/89 正常返回 |
| 整个 64 MiB 堆 | SHA-256 相同 |

本次 hook 统计包括 shim/返回路径，与历史报告的 562,855 项统计口径不同。验证只覆盖上述初始化路径和模拟环境，不等于 Android 真机上所有运行输入的等价证明。

## 重建和维护

见 `artifacts/scripts/README.md`。当前入口：

1. `prepare_tiny_analysis.py`：重建/核验分析 ELF。
2. `ida_restore_analysis.py`：live IDA 中分批恢复 BR、去除 guard 尾块、安装 switch、修复 FDE 范围。
3. `ida_verify_cfg.py`：live 或独立 idalib 副本验收，不保存、不退出 GUI。
4. `verify_tiny_analysis.py`：可重跑的初始化差分。

最终验收修复了旧脚本的一个持久化问题：构造 `switch_info_t` 时覆盖 `flags` 却未包含 `SWI_VERSION`，IDA 会按旧格式解释并清除 `SWI_USER`。现脚本明确保留 `SWI_VERSION | SWI_USER`，并在安装完后补齐所有目标边。此次另恢复了 90 个站点缺失的紧邻目标边。

保留 IDA 的 8 字节宏指令边界。对于已有 4 字节 B/BR，复用指令项并显式重建边，避免每次 `create_insn(BR)` 触发 ARM 寄存器回溯。关闭 `AF_JUMPTBL` 自动猜测，保留用户 switch；不要对全库无界 `auto_wait()`。

`repair_tiny.py` / `ida_clean_export.py` 目前生成的是 native guard 版本 `libtiny_patched.so`，与本次分析数据库不同。旧 `ida_finalize_tiny.py` / `ida_accept_tiny.py` 会退出 IDA，不能作为 live GUI 的日常维护入口。历史报告 `tiny_ida_acceptance.json` 不代表本次验收。
