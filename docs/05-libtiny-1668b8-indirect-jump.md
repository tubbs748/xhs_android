# sub_1668B8 函数区间与间接跳转机制（指令级实证）

> 2026-11-25。分析库：`artifacts/elf/libtiny.so.i64`（纯自动分析基线，未做任何 BR 修复）。
> 脚本：`artifacts/scripts/ida_analyze_1668b8.py`（纯 idalib，只读，close 不保存）。
> 产物：`artifacts/elf/func_1668b8_disasm.txt`（全区间逐指令）、`func_1668b8_analysis.json`。
> 边界依据：`tiny_repair.json` 的 FDE（docs/04，已过执行差分验证）。

## 1. 结论速览

- **实际区间 `0x1668b8..0x167344`（0xA8C = 2700 字节，675 个指令槽 / 656 个 IDA item）**。控制流闭包给出决定性证明（§2.1）：从入口 0x1668b8 出发，656/656 条 item 全部可达、零洞、无越界边、零外部入边。
- **RET(0x166c68) 不是函数结尾**：它只是一个块的出口。RET 之后的 0x166c6c..0x167344 共有 **28 个派发目标**（26 个经 BR switch + 直连 `B loc_1672E4` + canary `B.NE loc_166CE8`），只靠间接跳转进入，顺序执行根本到不了那里（§2.2）。
- IDA 自动分析把该区间切成 **41 个函数块**，恰好对应区间内 **41 个 BR 站点**（39 多目标 switch + 2 已证单目标 patch）。
- 间接跳转是**一套"锚点+打包常数"的编码寄存器传递系统**（§3），含无条件（纯算术链→BR）与条件（CSEL 选码→BR）两类：39 个站点中 **7 个由 CSEL 条件选址**；另有直接型条件边 `B.NE`。§4 给出两条完整数值闭环。
- **函数用途已实证**（§6）：字符串解密链最后一级——按位置调度（`i mod 4` 密钥字节 + `i mod 5` 操作选择）的逐字节变换；模拟执行把密文 `0x113198` 变为明文 `"api/v1/profile/android"`。

## 2. 函数实际区间的确定

### 2.1 控制流闭包（决定性证据）

脚本 `artifacts/scripts/ida_extent_1668b8.py`，边数据全部来自 repair.json 已验证目标集（执行差分验证，docs/04）：

| 检验 | 结果 |
|---|---|
| 边构成 | 39 个 switch 站点（69 个目标）+ 2 个 patch 站点（`0x166940→0x166eac`、`0x167310→0x167314`）+ 直连 `B`(0x1669c4→0x1672E4) + `B.NE`(0x166c50→0x166CE8) + 顺序边 |
| 可达闭包 | 从入口 BFS：**656/656 item 全部可达，零洞** |
| 越界检查 | 全部目标 ∈ [0x166944, 0x167314]，**无一边越出 [0x1668b8, 0x167344)**；且全部落在 item 边界上 |
| 入边封闭 | 全库 56,746 个 switch 站点 + 6,597 个 patch 站点中，**没有任何外部站点派发进本区间**（入边数 0）；入口 0x1668b8 本身无入边（真入口） |
| 底部封闭 | 最后一个块 `0x167340: BR X7 → 0x166e8c`（向后跳），无顺序流跌入下一函数 |

即：该区间从入口出发可达且仅可达自身——**函数恰好就是 [0x1668b8, 0x167344)**。

### 2.2 RET 之后为什么还有代码

`0x166c54: MOV SP,X29` → `LDP` → `0x166c68: RET` 只是**一个块的出口**（正常返回路径）。代码布局顺序 ≠ 执行顺序：RET 之后的块由派发进入——

- 26 个 BR switch 目标 > 0x166c68（如共享中转块 0x166EB8 的 6 目标 0x166F7C/0x166FC8/...，末端站点 0x167340 → 0x166E8C）
- 直连 `B loc_1672E4`（0x1669c4，位于 RET 之前就向后跳）
- canary 冷路径 `B.NE loc_166CE8`（0x166c50）→ `0x166ce8: BL .__stack_chk_fail`（noreturn）

所以从 0x166c68 顺序读到 0x167344 是**线性阅读陷阱**：这段代码没有一条从 0x166c68 顺序进入的路径。

### 2.3 静态特征四路互证（旁证）

| 证据 | 地址/值 | 说明 |
|---|---|---|
| FDE（eh_frame） | `0x1668b8..0x167344` | tiny_repair.json 中 4,594 个 FDE 之一；下一个 FDE 恰从 `0x167344` 起，零间隙 |
| Prologue | `0x1668b8: STP X29,X30,[SP,#-0x20]!` → `0x1668c8: MOV X29,SP` → `0x1668cc: SUB SP,SP,#0x80` → canary | 标准帧指针函数头；`0x1668b4: BL .__stack_chk_fail` 是上一函数的冷路径尾（noreturn，无顺序流入） |
| 唯一真出口 | `0x166c54..0x166c68: MOV SP,X29` → LDP×2 → `RET` | 全区间仅此 1 条 RET，是唯一恢复 X19-X23/X29/X30 的路径 |
| 下一函数头 | `0x167344: SUB SP,SP,#0x40` → `STR X30,[SP]` → `STP X20,X19,[SP]` | 叶函数变体 prologue，紧贴 FDE 末端，无填充 |

分支清点（656 item）：`BR Xn` ×41、`RET` ×1、`B` ×1、`B.cond` ×1、`BL` ×1（canary 失败，noreturn）、`BLR` ×0、CSEL 族 ×16、CBZ/TBZ ×0；19 个 8 字节宏指令（MOV+MOVK/ADRP+ADD 合并）。

## 3. 间接跳转的实现逻辑（五种要素）

### 3.1 跳表加载解码（表在 .data，表项本身已编码）

`.data` `0x8588A0..0x858920` 一带是密集指针表，RELATIVE 重定位后表值全部落在 **0x33–0x3E 百万**区间——远超代码范围（≤0x8EAB88），即**表存的是"编码值"而非最终地址**：

```
0x8588c0: 0x37842a0    0x8588c8: 0x33e7e18    0x8588d0: 0x3a849bc   0x8588d8: 0x39edb2c
```

解码指令形态（函数头，`0x1668d8..0x166908`）：

```asm
ADRP  X9, #off_8588D0@PAGE
LDR   X7, [X9,#off_8588D0@PAGEOFF]     ; X7 = 0x3A849BC（编码表值）
MOV   X10, #0xFFFFFFFFFFFF24F0
MOVK  X10, #0xFC6E,LSL#16              ; X10 = 0xFFFFFFFFFC6E24F0（打包负常数）
...
ADD   X7, X7, X10                      ; 解码：0x3A849BC - 0x391DB10 = 0x166EAC
BR    X7                               ; 0x166940 → 0x166EAC（与 docs/04 记录的边一致）
```

打包常数为 32 位 MOV+MOVK 拼装、符号扩展后当 64 位负数用（`0xFC6E24F0`、`0xFC9E2A6C`、`0xFCACBDB8`、`0xFCDD27DC`…）。

### 3.2 锚点+正 delta 编码（另一方向）

真实目标地址先以 ADRP/ADD 物化（IDA 可解析出符号），再**加一个正打包常数**变成编码态骑进寄存器，等后面的中转块把 delta 减掉：

```asm
ADRP  X5, #sub_166F7C@PAGE
ADD   X5, X5, #sub_166F7C@PAGEOFF      ; X5 = 0x166F7C（锚点=真实目标）
MOV   W4, #0xD824
MOVK  W4, #0x322,LSL#16                ; W4 = 0x0322D824（正 delta）
ADD   X6, X5, X4                       ; X6 = 0x33947A0（编码态 = 目标 + delta）
```

### 3.3 链式累加 + 共享中转块

编码态跨块传递，每块加自己的有符号 delta，最后在**共享中转块**统一结算再 BR。中转块被多条路径进入，故一个 BR 站点多目标——这是 IDA 无法固定直连的原因：

```asm
0x166EAC  MOV  X7, #0xFFFFFFFFFCDD27DC   ; delta = -0x322D824（恰好是 3.2 的正 delta 的相反数）
0x166EB4  ADD  X6, X6, X7
0x166EB8  BR   X6                        ; 共享中转，repair.json 记录 6 个目标
```

### 3.4 条件分派：CSEL 选码 + B.cond 直连

ARM64 没有"条件间接跳转"，条件性全部由软件实现，本函数共两种形态：

1. **CSEL 选码 → BR**（39 个站点中 7 个由 CSEL 条件选址）：16 处 CSEL 族在两个编码态（或两个直连物化地址，如窗口一里的 `sub_166AC0`/`sub_166C44`/`sub_166BA0` ADRP+ADD 对）间按 flags 选择，随后同一条 BR 因入射值不同而多目标：

```asm
0x1669FC  CSEL X6,  X7,  X6, EQ
0x166A04  CSEL X19, X21, X19, EQ
```

2. **B.cond 直连**（仅 1 处）：`0x166c50: B.NE loc_166CE8` → canary 冷路径，直接型条件边，目标仍在区间内。

### 3.5 对 IDA 的效果

每个 BR 无控制流边 → IDA 在此处截断函数块、把下一可达块当新函数起点 → 41 BR = 41 块；Hex-Rays 入口只剩 `BR X9` 或 JUMPOUT。docs/04 的修复法即：FDE 定界 + 有限集合传播/Z3 解出每站点目标集 → 已证单目标的改直连 B，多目标的装用户 switch。

## 4. 数值闭环验证（两条，零运行成本）

**链一（表解码）**：`BR X7@0x166940`：X7 = table[0x8588D0] + 0xFFFFFFFFFC6E24F0 = 0x3A849BC + (−0x391DB10) = **0x166EAC** —— 与 docs/04 关键样例 `0x166940 → 0x166eac` 完全一致。

**链二（锚点编码→共享中转）**：入口块 X6 = 0x166F7C + 0x0322D824 = **0x33947A0**；经 0x166EAC 加 −0x322D824 还原 = **0x166F7C** → `BR X6@0x166EB8` → 0x166F7C，正是 repair.json 中该中转块的 6 个记录目标之一。同法可算得 6 目标所需的入射编码值全部为 `目标 + 0x322D824` ∈ `0x33946E0..0x3394860`，与表值/中间态量级（0x33–0x3E 百万）吻合。

## 5. 与修复数据的一致性

- 区间内 BR 站点 41 处 ≈ repair.json 记录的该函数 39 个 switch 站点（其余 2 处为直连/单目标站点，见 docs/04 的 6,597 直连补丁逻辑）。
- 共享中转 `0x166eb8`（6 目标）、`0x167104`（6 目标）与 repair.json 完全一致。
- 656 item > 675 槽少 19：含 19 个 8 字节宏指令（ADRP+ADD、MOV+MOVK 合并），修库时建码必须按 item 边界处理（docs/04 §脚本注意事项）。

## 6. 伪代码恢复与函数用途（idalib 单函数修复 + 模拟验证）

脚本 `artifacts/scripts/ida_decompile_1668b8.py`，在基线 i64 的**副本**上完成（基线只读不动）：

| 步骤 | 结果 |
|---|---|
| 基线反编译 0x1668b8 | 失败：函数被切在 `0x166944`，伪代码只剩 canary + `BR X7`（5 行） |
| FDE 定界 + 39 个稀疏 switch（`ida_nalt.switch_info_t`，`SWI_SPARSE\|SWI_USER`，表写进合成段 `tiny_br_tables`@0x10000000） | `calc_switch_cases` 全部通过 |
| 2 个已证单目标 BR 改写为 `B`（`(5<<26)\|imm26`，del_items→put_dword→create_insn） | 入口块接通 |
| 修复后反编译 | **277 行完整状态机伪代码**，与旧 GUI 修复库的 `pseudo_1668b8.c` 结构一致 |

坑：合成表段必须先 `add_segm_ex` 再 `put_bytes`，否则写到未映射地址静默失败、switch 全部无效。

### 6.1 函数用途

`sub_1668B8(buf, len)` = **按位置调度的逐字节密钥变换**（原位、单遍、字节粒度）：

- 密钥字节 `K[i] = 0x14745E02` 的第 `(i mod 4)` 字节（02 5E 74 14 循环）
- 旋转量 `r[i] = K[i] mod 7`（除七取余的编译器乘法恒等式可直接在伪代码里看到）
- 操作选择 `op = i mod 5`，在 {XOR K、ROL(r+1)、ROR(r+1)（即 `ROL(7-r)`）、SUB K、XOR/NOT 组合} 五种间切换
- `i == len` 返回——整个函数就是一个循环展开的字节变换状态机

调用链（调用方 `sub_186AAC`，基线反汇编 0x16688c 处 `BL sub_1668B8` 可见）：
`alloc(23)` → `sub_5F69F4(dst, rodata 0x113198, 22)`（核心，修复后已证为字节拷贝）→ **`sub_1668B8(dst, 22)`（后处理=最后一级解密）** → 返回明文字符串。

### 6.1.1 精确算法规格（真值表拟合还原 + 三重验证）

参考实现：`artifacts/scripts/sub1668b8_ref.py`（含自检、逆变换与模拟器差分）。对每个位置 `i = 0..len-1`：

```
K = (0x14745E02 >> (8*(i%4))) & 0xFF     # 密钥字节, 周期 4: [02 5E 74 14]
r = K % 7                                # 旋转量
op = i % 5                               # 操作选择, 周期 5
op==0: y = x ^ K                         # XOR
op==1: y = (x ^ K) ^ 0xFF                # XNOR (=~(x^K))
op==2: y = (x - K) & 0xFF                # SUB
op==3: y = ROR8(x, r+1)                  # 右旋
op==4: y = ROL8(x, r+1)                  # 左旋
```

- 每个位置的输出只依赖该位置的输入字节 → 变换是 20 个固定单字节映射的拼接（周期 `lcm(4,5)=20`）。
- 与伪代码互证：`v30 = 0x14745E02 >> (8*(i&3))`（密钥）、`v31 = v30 - 7*(…)`（`%7` 恒等式）、`x<<(r+1) | x>>(7^r)` = ROL(r+1)、`x<<(7^r) | x>>(r+1)` = ROR(r+1)（移位互补）。
- 逆变换（加密方向）：op0 `^K`；op1 `(y^K)^0xFF`；op2 `+K`；op3 `ROL(r+1)`；op4 `ROR(r+1)`。

验证（全部通过）：
1. **真值表探针**：24 字节等值缓冲 ×256 种字节值 → 每位置 256 项映射全部被闭式公式覆盖，period-20 成立；
2. **模拟器差分**：参考实现公式直连 tinyemu，50 组随机缓冲（长度 1..64）逐字节一致 ALL PASS；
3. **已知密文**：`63d1dd97ce6fa48493f612826e56797593c24ede6bc5` → `"api/v1/profile/android"`，逆变换往返一致。

拟合时的表面异常说明：op3 在 `i=13`（K=0x5E, r=3）拟合出 ROL(4)——因 `r+1=4` 时 `ROL(4) ≡ ROR(4)`（互补移位相等），拟合器按候选字典序先报 ROL；op3 统一为 ROR(r+1)。

### 6.2 行为级证明（tinyemu 模拟）

```
ciphertext @0x113198: 63d1dd97ce6fa48493f612826e56797593c24ede6bc5
after sub_5F69F4    : 63d1dd97ce6fa48493f612826e56797593c24ede6bc5   (拷贝, 与 docs/03 更正一致)
after sub_1668B8    : 6170692f76312f70726f66696c652f616e64726f6964
plaintext           : "api/v1/profile/android"
```

即：sub_1668B8 把 22 字节密文变换为明文 API 端点路径 `api/v1/profile/android`——字符串解密链的最后一级，实证闭环。

### 6.3 修复版数据库

`artifacts/elf/libtiny_1668b8_repaired.i64`（仅本函数修复，其余仍为基线），GUI 打开即可看到 277 行伪代码。基线 `libtiny.so.i64` 未被修改。

### 后续 CFF 清理实验

2026-11-26 在原始机器码上进一步按入口状态拆分共享分发块，生成了可独立导入的单函数清理 ELF。该实验的当前 live IDA 对照为 290 行，清理后为 98 行；41 条 BR 全部消除，389 组正常调用及 3 组栈保护失败对照通过。历史 277 行是上面修复副本的结果，不能与此次对照混为一组。方法、代码、验证边界和完整产物见 [CFF 单函数清理实验](cff-single-function-cleanup.md)。

## 7. 复现

```bash
cd artifacts/scripts && ../../.venv/bin/python -I ida_analyze_1668b8.py
```

边界 FDE 数据源：`artifacts/emu_out/tiny_repair.json`；全区间指令流：`artifacts/elf/func_1668b8_disasm.txt`。
