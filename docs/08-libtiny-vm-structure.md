# libtiny VM 结构澄清与运行时 opcode 表重建

> 背景：Layer 2 分析（docs/07）中曾把 `sub_29B2FC` 定性为"wasm VM 解释器"——**该定性错误，本文修正**。
> 方法：trace 热点统计 + dispatch 微 trace 重建 + IDA 静态对拍。日期 2026-11-26。
> 前置：docs/03（WAMR 派生装载器/私有格式）、docs/04（全库计算尾跳）。基址 = 0x79BAA02000。

## 1. 定性修正：谁才是真正的 VM

| 函数 | 尺寸 | trace 执行量（236642–11662260） | 定性 |
|---|---|---|---|
| sub_29B2FC | 0x8B70 | **9,026 行** | **OLLVM 平坦化 native 业务函数**（非解释器） |
| **sub_82C520** | **0xD8B8** | **1,642,284 行 / 31,590 次 dispatch** | **真正的字节码解释器** |
| sub_77FD04 | 0x44CC | 4,713,941 行 | 执行量最大，角色未查（待查项） |
| sub_5E68FC | 0x258C | 788,764 行 | SHA-256 transform |
| "other" | — | 4,271,604 行 | 其余 native（含 sha 区 0x842xxx、组装 pc 0x84E610/0x84F230 等） |

**sub_29B2FC 不是 VM 的证据**：
- 函数头 `SUB SP,SP,#0x970; MOV X19,SP`（0x29B318/0x29B31C）——**x19 指向局部栈帧**，旧分析所称"VM 槽位 x19+0x4e0/0x518/…"实为 **0x970 字节栈帧的局部变量**。
- 函数内所有 `br x8` 全 trace 仅执行 5–6 次（逐指令解释器不可能）；是 docs/04 型计算尾跳
- 无取指循环、无 handler 表查询
- 其针对 digest[0..15] 的 XOR/lsl/csel 算术链包含实际的 **GF(2⁸) 倍乘与混合**，不能全部归为无业务含义的 MBA 混淆。现已恢复为首字节 bit7 置 1 后的固定 16×16 矩阵变换，并与原始 ARM64 执行对拍；周围混淆的地址计算和间接跳转也属于 native 控制流，不是字节码执行。公式、完整输入和实现见 [x-mini-sig 分析](07-x-mini-sig-layers.md)。
- 它直接调用 SHA-256 init/update/final。QBDI 文本中的 BL 操作数是相对位移；旧分析误认为两个 thunk 的 `0x343228/0x346AAC` 实际均指向 `0x5E5FEC`。本函数边界为 `[0x29B2FC,0x2A3E6C)`，由 FDE、真实调用、序言及返回共同确认。完整消息拼接和标准 SHA-256 对拍见 [x-mini-sig Layer 2](07-x-mini-sig-layers.md)。

## 2. 真解释器 sub_82C520 的内部结构（dispatch 全链，trace 行号钉死）

微 trace（line 2508479–2508489）：

```asm
82C650  mov x24, x25                      ; 装载字节码 PC
82C654  ldrb w9, [x24], #0x1 => [W9=0x30] ; ① 取指：单字节 opcode，post-inc
82C658  cmp w9, #0xFF                     ; ② 0xFF = 特殊路径（前缀/扩展）
82C65C  b.eq #0xD608  → loc_839C64        ;    非法/特殊 handler
82C660  adr x10, #-64 => [X10=0x79bb22e620]; ③ handler 区基址 = libtiny+0x82C620
82C664  ldrh w8, [x21, x9, lsl #1] => [W8=0x1CA9] ; ④ 查表：X21 → 256×u16 偏移表
82C668  add x10, x10, x8, lsl #2          ; ⑤ handler = 0x82C620 + table[opcode]×4
82C674  br x10                            ; ⑥ 分发 → 0x8338C4
8338C4  ...                               ; handler 体执行
```

- **字节码 PC 寄存器 = X24**（post-inc）
- **handler 偏移表 = X21 指向 256×u16**（表项 ×4 + 基址 0x82C620）
- **X21 两个观测值**：`0x79bab145de` ≡ libtiny+**0x1125DE**（静态 rodata 表，@line 2508474 `adrp+add` 设置）；`0x7c6f497334`（堆，@line 2508576）——**运行中表被切换/patch，机制待查**
- 每条 VM 指令 ≈ 52 行 native（OLLVM 展开），31,590 条指令 → 164 万行

## 3. 字节码 buffer 地址（trace 实测）

| buffer | 地址范围 | 说明 |
|---|---|---|
| 主战场（堆） | **0x7c6f3f1573 – 0x7c6f3f3770** | 连续执行，跨 line 2508699–10725608（贯穿整个 wasm 阶段），跨度 ~8.7KB |
| 栈上（一次） | 0x797c84c3b4 | line 2508479，仅 1 次取指（opcode 0x30），性质待查 |

buffer 是运行时经 reader 提供的（docs/03 §6：真实业务模块从未静态提取）。函数体结构 = docs/03 §5.7 私有外壳（`body_size:uleb | locals 分组 | 指令流`）。

取指流样本（0x7c6f3f1574 起 8 条）：`00 4c a1 be 17 4c 38 65`
—— 0x4C=i32.const、0x65=block（见 §4 交叉验证；取指间隔大是因为立即数由 handler 内读取，不经 82C654）。

## 4. opcode 语义：静态表 + 运行时表 + 交叉验证

### 4.1 静态表（IDA dump @0x1125DE，512B = 256×u16）——【2026-11-26 修正：无 patch】

- ~~"运行时与静态不一致，表被 patch"~~ **该结论是 dump 错位导致的误判，已推翻**。
- 字节级复验（get_bytes @表偏移 2×opcode，LE u16）：`0x30→0x1CA9 ✓`、`0x4C→0x11B0 ✓`、`0x66→0x1039 ✓`、`0xB2→0x0A5F ✓`——**静态表 = 运行时表，逐一吻合**；IDA 反编译亦独立证实（`word_1125DE[0x30]` 解析到 case 0x8338C4 = 0x1CA9×4）。
- 待查项 H **消解**：X21 的堆值 0x7c6f497334 只是同一张表的**堆副本**（每模块实例复制一份），无重排/patch 机制。**静态 dump 即 ground truth，转换器可直接用 0x1125DE 的 512B 做逆映射**。

### 4.2 运行时表（从 trace 31,590 次 dispatch 重建，实际生效）

| opcode | 表值 | handler | 执行次数 | 语义（对拍 docs/03 §5.9） |
|---|---|---|---|---|
| 0x00 | 0x0573 | 0x82DBEC | 2 | ? |
| 0x12 | 0x0351 | 0x82D364 | 9 | ? |
| 0x13 | 0x0226 | 0x82CEB8 | 7 | ? |
| 0x17 | 0x12D7 | 0x83117C | 3 | ? |
| 0x1B | 0x0101 | 0x82CA24 | 14 | ? |
| 0x1C | 0x0F5B | 0x83038C | 151 | ? |
| 0x26 | 0x14AB | 0x8318CC | 3094 | ? |
| 0x2F | 0x1338 | 0x831300 | 18 | ? |
| 0x30 | 0x1CA9 | 0x8338C4 | 1 | ? |
| 0x32 | 0x13FE | 0x831618 | 23 | ? |
| 0x38 | 0x1130 | 0x830AE0 | 3009 | ? |
| 0x46 | 0x0191 | 0x82CC64 | 1784 | ? |
| **0x4C** | 0x11B0 | 0x830CE0 | **3165** | **i32.const ✓** |
| 0x4E | 0x131B | 0x83128C | 213 | ? |
| 0x55 | 0x08A2 | 0x82E8A8 | 184 | ? |
| 0x58 | 0x11CF | 0x830D5C | 1782 | ? |
| 0x60 | 0x12B9 | 0x831104 | 1766 | ? |
| 0x62 | 0x0191 | 0x82CC64 | 324 | ?（与 0x46 同 handler！） |
| **0x65** | 0x04B5 | 0x82D8F4 | **363** | **block ✓** |
| **0x66** | 0x1039 | **0x830704** | **11083（最热）** | **fast local.get（装载期重写码）✓** |
| 0x6C | 0x130C | 0x831250 | 477 | ? |
| 0x6F | 0x0E27 | 0x82FEBC | 28 | ? |
| 0x73 | 0x091D | 0x82EA94 | 324 | ? |
| **0x7A** | 0x078D | 0x82E454 | **36** | **loop ✓** |
| 0x80 | 0x07E6 | 0x82E5B8 | 24 | ? |
| 0x83 | 0x073F | 0x82E31C | 239 | ? |
| 0x84 | 0x0C19 | 0x82F684 | 10 | ? |
| 0x86 | 0x029F | 0x82D09C | 137 | ? |
| 0x88 | 0x0C2A | 0x82F6C8 | 1 | ? |
| 0x89 | 0x0088 | 0x82C840 | 167 | ? |
| 0x8B | 0x0A50 | 0x82EF60 | 146 | ? |
| 0x8C | 0x0EB0 | 0x8300E0 | 6 | ? |
| 0xA1 | 0x0C53 | 0x82F76C | 3 | ? |
| 0xAB | 0x0D2E | 0x82FAD8 | 12 | ? |
| **0xB2** | 0x0A5F | 0x82EF9C | **100** | **end ✓** |
| 0xB3 | 0x0A73 | 0x82EFEC | 16 | ? |
| 0xB4 | 0x0F4C | 0x830350 | 1639 | ? |
| 0xBE | 0x0C7E | 0x82F818 | 1223 | ? |
| **0xBF** | 0x085D | 0x82E794 | **7** | **i64.const ✓** |

（0x46 与 0x62 共用 handler 0x82CC64——同签名数值指令或 i32/i64 对偶；热点 pc 0x830718/0x830728 = 0x66 handler 循环体，11083 次 ✓）

### 4.3 结论

- 执行的字节码 **确实是 docs/03 核实的 WAMR 派生私有 wasm 变种**：6 个已恢复语义（i32.const/block/loop/end/i64.const/fast-local.get）在运行时 dispatch 全部对拍成功
- opcode 空间稀疏（39/256 被执行；静态表大量 0x3591 占位）——**opcode 数值被魔改重排**，但表本身未被 patch（§4.1 修正）
- 完整语义恢复路径：IDA 反编译各 handler（0x82C620+offset），以 trace 值栈行为对照

### 4.4 解释器机器模型（2026-11-26 disasm 钉死，转换器的执行语义参考）

**寄存器角色**（巨函数 sub_82C520 内全局约定）：

| 寄存器 | 角色 | 证据 |
|---|---|---|
| X23 | 值栈 SP，**4B cell、向下生长**；pop=`LDR [X23,#-4]!`、peek=`LDUR [X23,#-4]`、push=覆写 `[X23,#-4]`；i64 用 8B（#-8） | 各 handler 一致 |
| X24 | 字节码 PC（取指 `LDRB [X24],#1` post-inc） | dispatch 微 trace |
| X25 | PC 镜像/操作数消费指针（handler 读立即数用 `[X25,#1]`、`X25+=2`） | 0x38/0xBE/0x4C |
| X26 | 当前函数 code end（每 handler 尾部 `CMP X24,X26` 边界检查） | 通用 epilogue |
| X27 | 重分发选择子表基址 **0x8AD0E0** | `[X27,sel]` |
| X30(LR) | 复用为全局基址：**`[X30+0x68]` = linear memory base** | 0x26/0x46/0x62/0x73 |
| X17 | locals 基址（`STR [X17, idx,UXTW#2]`） | 0x38/0xBE |
| X4 | globals 数组基址（32B/项；+0x18 初始化标志、+0x10/+0x78 字段） | 0x17 handler 0x83117C |
| X6 | control stack 基址（+0x10 计数/边界、**+0x40 → 64B/项 csp 块结构**：+6 u16 arity） | 0x60 |

**重分发机制**（每个 handler 尾部统一模式）：`CSEL sel₁,sel₂,cond → LDR X8,[X27,sel] → SUB X8,#0x6832383C(1748121660) → BR X8`。选择子表已全量 dump（1645 项，`/tmp/xmini_dispatch_table.txt`，格式 `sel:target`）。公共对：`0xE0→0x839DA0`（函数出口/return）、`0x1848→0x82C64C`（回 dispatch 顶）。**推论：OLLVM 平坦化只在分发层——handler 体是干净的顺序栈机代码，无嵌套平坦化**。

**LEB128 约定**：立即数一律有符号 LEB（`LDRSB` 判首字节符号、`AND #0x7F; LSL 7k; ORR` 逐字节累积）；memarg 偏移同样 LEB；局部/全局索引 unsigned LEB。与标准 wasm 一致 ✓。

**0x30（入口伪 opcode）**：解释器从栈上槽位预装 opcode=0x30 开始首轮 dispatch，handler 0x8338C4 = **函数帧装配**（frame pool 分配、params/locals 布局清零、压 block 头、PC 切到函数代码）= 顶层 invoke 的 call/enter，与 trace 中 0x30 仅执行 1 次（栈上 buffer 0x797c84c3b4）吻合。

### 4.5 opcode 语义表（含 x-mini-s1 完整执行链修正）

`x-mini-s1` 的完整输入/输出与 guest 数据流揭示了此前 handler 局部分析中的误判。下表已修正实际执行的 0x60、0x6F、0x80、0x32、0x13、0x89；未执行变体不因此自动确证。算法及逐项证据见 [x-mini-s1-layers.md](x-mini-s1-layers.md)。

**方法**（从 20 个 trace 锚点扩到全量）：静态映射表 @0x1125DE → 181 个 handler 全量窗口反汇编（`/tmp/xmini_handlers_dump.txt`）→ all-pairs 形状聚类（union-find，ratio≥0.70，49 簇，`/tmp/xmini_handler_clusters.txt`）→ 同族差分一条指令定语义（比较族看 CSET 条件码、ALU 族看运算指令、load/store 族看位宽 LDR/STR/边界检查）→ 重分发选择子续接链查表（`/tmp/xmini_dispatch_table.txt`）→ trace 执行计数交叉验证。全映射：`/tmp/xmini_opcode_handler_map.txt`。

#### 4.5.1 已执行 39 opcode（合计 31,590 dispatch，语义全部闭环）

| opcode | 次数 | 语义 | handler | 证据 |
|---|---|---|---|---|
| 0x66 | 11083 | fast local.get（装载期重写码） | 0x830704 | `STR W,[X23],#4` push；与 0x32 的 drop 对照 |
| 0x4C | 3165 | i32.const (signed LEB) | 0x830CE0 | LEB 判续位+符号扩展 |
| 0x26 | 3094 | i32.load8_u | 0x8318CC | `LDRB [X30+0x68 基址]`+边界 |
| 0x38 | 3009 | local.set (i32) | 0x830AE0 | `pop → STR [X17, idx×4]` |
| 0x46 | 1784 | i32.store8 | 0x82CC64 | `STRB value,[mem,addr+off]` |
| 0x58 | 1782 | i32.add | 0x830D5C | `pop; peek; ADD; push` |
| 0x60 | 1766 | **call** | 0x831104 | LEB function index；index 4/5/7/8 到 srand(time)/rand/time/返回0的宿主，6 到 memcpy |
| 0xB4 | 1639 | i32.xor | 0x830350 | `EOR` |
| 0xBE | 1223 | local.tee | 0x82F818 | peek 不弹栈 |
| 0x62 | 324 | i32.store16 | 0x82CC64(共享) | `CMP W9,#0x46` 回显分叉 |
| 0x73 | 324 | i32.load16_u | 0x82EA94 | `LDRH` |
| 0x65 | 363 | block | 0x82D8F4 | docs/03 对拍 |
| 0x83 | 239 | br_if | 0x82E31C | pop cond；真→0x8343B4 |
| 0x6C | 477 | i32.or | 0x831250 | `ORR W,W,W` |
| 0x4E | 213 | i32.ne | 0x83128C | `CSET NE` |
| 0x55 | 184 | i32.shl | 0x82E8A8 | `LSL` |
| 0x1C | 151 | i32.shr_u | 0x83038C | `LSR` |
| 0x89 | 167 | **i32.load** | 0x82C840 | CRC32 表和排列元素实际读取 4 字节 |
| 0xB2 | 100 | end | 0x82EF9C | docs/03 对拍 |
| 0x86 | 137 | i32.store（与 0x09 共享） | 0x82D09C | STR 对偶族 |
| 0x8B | 146 | i32.and | 0x82EF60 | `AND W,W,W` |
| 0x7A | 36 | loop | 0x82E454 | docs/03 对拍 |
| 0x80 | 24 | **br** | 0x82E5B8 | LEB label depth；四种变换后均跳当前 guest 函数的公共循环尾，并非 return |
| 0x32 | 23 | **drop (i32)** | 0x831618 | memcpy/memset 返回值之后 `SUB X23,#4`，消耗栈顶值 |
| 0x6F | 28 | **br_table** | 0x82FEBC | 8块选择、4种变换选择、55项ASCII分支表；malloc/free为辅助表管理 |
| 0x2F | 18 | i32.lt_u | 0x831300 | `CMP; CSET CC`（18 次执行） |
| 0x1B | 14 | i64.store（与 0xCC 共享） | 0x82CA24 | STR 8B |
| 0xB3 | 16 | select (i32) | 0x82EFEC | 条件选择 |
| 0xAB | 12 | i32.gt_s | 0x82FAD8 | `CSET GT` |
| 0x17 | 3 | global.set | 0x83117C | X4[idx×32] 全局表 |
| 0x13 | 7 | **i64.load** | 0x82CEB8 | 排列初始化一次读取相邻两个 uint32；实际 `LDR X8,[X9]` 在 0x82D094 |
| 0xBF | 7 | i64.const | 0x82E794 | docs/03 对拍 |
| 0x12 | 9 | i32.eqz | 0x82D364 | `CMP #0; CSET EQ` |
| 0x84 | 10 | **i32.rem_s** | 0x82F684 | `a==INT32_MIN&&b==-1→0`（CCMP nzcv=#0 链）+ b==0→0x2A68 trap + SDIV/MSUB@8326DC——wasm 规范三分支全对上 |
| 0x8C | 6 | i32.mul | 0x8300E0 | MUL |
| 0x00 | 2 | global.get (i32 变体) | 0x82DBEC | X4 表 → `[entry+0x10]+0x78` 读 + loc_832050 push；0x22/0x5D/0x78 = 其他类型变体 |
| 0xA1 | 3 | i32.sub | 0x82F76C | SUB |
| 0x30 | 1 | call/enter（函数帧装配） | 0x8338C4 | 顶层 invoke |
| 0x88 | 1 | **0xFC 饱和截断族分发器** | 0x82F6C8 | 操作数字节=子 op 索引，12-case 跳表 @8327B4（`CMP #0xB`）；case0=FCVTZS+0x4F000000/0xCF000001 饱和检查=i32.trunc_sat_f32_s |

#### 4.5.2 未执行但已静态定位（handler 体模式证据，转换器可用）

**i32 ALU/位**：div_s=0x52(SDIV@830F44)、div_u=0x4B(UDIV@82D3A0)、rem_u=0x9B(UDIV@830960)、mul=0x8C、shl=0x55、shr_s=0x98、rotl=0xC8(ROR W@82F088，与 0xAC 配对)、rotr=0xAC(ROR W@82F7A8)、popcnt=0x25(ADDp@830F04)、clz·ctz 对=0xD1/0xB5（宽度参数 0x20，0xD1 续接 TST#1=右扫→ctz 倾向，未终验）

**i32 比较（CSET 全谱）**：eq=0xC5、ne=0x4E、lt_s=0x50(LT)、lt_u=0x2F(CC)、gt_s=0xAB(GT)、gt_u=0x77(HI)、le_s=0x5B(LE)、le_u=0x0F(LS)、ge_s=0x79(GE)、**ge_u=0x9A(CS)**

**i64**：add=0xBC、sub=0x74、mul=0xAE、div_s=0x04(SDIV X@830C50)、div_u=0x41(UDIV X@830B34)、rem_s=0xC2、rem_u=0x81(UDIV X@830DD4)、and=0x3A、**or=0x94(`ORR V0.8B,V1.8B,V0.8B`@82E39C)**、xor=0x07(EOR X@82FE80)、shl=0xA5、shr_s=0x96、shr_u=0x27、rotl=0xA3(ROR X@830220)、rotr=0x6E(ROR X@830B94)、popcnt=0xC1、**eqz=0xB1(ORR low|high; CMP#0; CSET EQ@830440)**、clz·ctz 对=0x8E/0x90（宽度 0x40，0x90 LDP+BFI 合并 8B、TST X11,#1→ctz 倾向，未终验）

**i64 比较**：eq=0xA4、ne=0xA6、lt_s=0x7E、lt_u=0xA0、gt_s=0x6D、gt_u=0x69、le_s=0x2C、le_u=0xA9、ge_s=0x75、ge_u=0x28

**f32**：add=0x2E、sub=0x4F、mul=0x14、div=0x0E、sqrt=0x4D、**min=0xCF/max=0xFC(FCSEL+NaN 检查对)**、floor=0x70(FRINTM S@82FFE4)、trunc=0x3E(FRINTZ)、nearest=0x40(FRINTI)、ceil=0xA8(FRINTP)、neg=0x3C、copysign=0x20、const=0xD0、convert_i32_s=0xB0(SCVTF S)、convert_i32_u=0x33(UCVTF S)、convert_i64_s=0x37、convert_i64_u=0x82、demote_f64=0xC4；比较 eq=0x49/ne=0x05/lt=0x48(MI)/gt=0x2B/le=0x7B(LS)/ge=0x44(GE)

**f64**：add=0x1F、sub=0x24、mul=0xD2、div=0x8F、**sqrt=0x97(FSQRT D@82DC54)**、**abs=0xCB(AND X,#0x7FFF…@82FA60)**、**neg=0x63(负半字 AND #0x7FFFFFFF/非负 ORR #0x80000000=XOR 符号位@82E1E0)**、**copysign=0x54(AND 清符号+FCSEL 按 y 符号@830A00)**、floor=0x2A(FRINTM D)、**ceil=0x5C(FRINTP D@8305D4)**、trunc=0x72(FRINTZ)、nearest=0xA2(FRINTI)、const=0x8A、convert_i32_s=0x7F(SSHLL 符扩+SCVTF@82DB08)、convert_i32_u=0x51(UCVTF D@831678)、convert_i64_s=0x45(SCVTF D@831560)、convert_i64_u=0xAA、promote_f32=0x53；比较 eq=0x15/ne=0x6A/lt=0xB6(MI)/gt=0x1A/le=0xCE(LS)/ge=0x8D(GE)

**截断转换（trap 版，NaN/越界→trap）**：i32.trunc_f32_s=**0x61**（FCMP VS 检查+0x4F000000/0xCF000001=±2^31 界@830E74）、i32.trunc_f32_u=0x3F、i32.trunc_f64_s=0x85、i32.trunc_f64_u=0x59、i64.trunc_f32_s=**0x9C**（2^63 界 0x5F000000/0xDF000001@82FDEC）、i64.trunc_f32_u=0x9D、i64.trunc_f64_s=0x7C、i64.trunc_f64_u=0xBB；**0x34/0xC9 = f64→int 截断对**（FCMP D0,D0 NaN trap，s/u 未分辨）；饱和版全走 0x88 的 12-case

**符号扩展**：i64.extend_i32_s=0xC7（4B cell `ASR #0x1F` 补高 32→8B@82F990）与 0x5E（8B 就地同法@82D6A0）；**i32.extend8_s=0x11(LDURSB@8312CC)**、**i32.extend16_s=0xB9(LDURSH@82F7E4)**、**i64.extend8_s=0x56(LDURSB X+LSR#0x20+STP@82D400)**

**load/store 位宽族**：i32.load=0x89、i64.load=0x13（0x21/0x92 变体另行核实）、i32.load8_s=0x57、load8_u=0x26、load16_s=0x87、load16_u=0x73、i64.load8_s=0x42、i64.load8_u=0x35、i32.store={0x09,0x86}、i64.store={0x1B,0xCC}、i32.store8=0x46、store16=0x62、**i64.store8/16/32={0x68,0x93,0x9E}（共享 82C678，`CMP W9,#0x68` 回显分叉）**；共享 handler 的未执行变体必须核对完整分叉，不能仅按入口合并语义

**变量/常量/栈**：local.get fast=0x66、local.set=0x38、tee=0xBE、i32.const=0x4C、i64.const=0xBF、f32.const=0xD0、f64.const=0x8A、global.get={0x00,0x22,0x5D,0x78}、global.set=0x17、**push 常量 0=0x95(STR WZR@830930)**、**drop32=0x32**；0xAF/0x7D 的相似 SUB 只能提供 drop 变体线索，未作本次执行验证

**控制**：block=0x65、loop=0x7A、if=0x1E（blocktype 解码 `LDRB [X25+1]; SUB #0x7C; switch`）、end=0xB2、br=0x80、br_if=0x83、br_table=0x6F、call=0x60、顶层 call/enter=0x30（0x99/0x3D 的表控制变体另行核实；独立 return opcode 本次未确证）、**0x9F=表索引控制 op（[X6+0x98] 表+[+4] 计数+越界 trap→call_indirect 中等置信@82DD94）**、select i32=0xB3/select f64=0x2D、nop={0x23,0x36,0xC3,0xCD,0xFE}、br fast 直跳={0xCA,0xAD}、frame resume=0x71（`LDUR X25,[X1,#-0x10]` 取帧存 PC 续跑@82D584）、深层 br 多值搬运体=0x8343B4 共享体（MNEG X8,#0x18 帧回走+Q-reg 值搬移）、**LEB 前缀桩={0x03,0x0D,0x16,0x1D,0x39,0x76}**（`LDRSB [X24]`+TST 0x80+续接链 83136C/82FC24/832DC8…=多字节 LEB 流水线，语义在下游）

**内存/其他**：memory.size=0xC0、memory.grow=0x31、atomics 二层分发=0x0C（79-case jpt@831DC8）、bulk 栈搬移=0x91、native helper=0xFF、无效桩 64 个→0x839C64、0x67→0x839C70

#### 4.5.3 本轮关键修正（对照旧 §4.5）

1. **0x13 = i64.load**：实测连续 8 字节的排列初值；不能只看 handler 某个 4 字节装载分叉。0x92 未随之确证。
2. **0x89 = i32.load**：实测 CRC 表项和排列 uint32 元素；0x21 未随之确证。
3. **0x88 = 0xFC 饱和截断族分发器**（旧记 if 错）；**0x1E = if**（blocktype switch）
4. **0x80 = br**、**0x60 = call**、**0x6F = br_table**：通过完整 guest 控制流和宿主目标证实，撤销先前依据 handler 局部形状的 return/br/call native 标签。
5. **0x84 = i32.rem_s**（新定位；wasm 规范三分支：b==0 trap、INT32_MIN%−1=0、SDIV/MSUB）
6. **0xB1 = i64.eqz**（旧顺带表把 0x830DD4/0x830B34 记成 i64.eqz 错——那两个实为 i64.rem_u/i64.div_u）
7. **0x32 = drop (i32)**：递增地址 push 后，SUB 4 是弹栈；其余类似 opcode 尚须分别核实。
8. clz/ctz 旧指派（0xD1/0x8E）部分成立，但成对结构（0xD1/0xB5、0x8E/0x90）与 ctz 倾向（TST#1）为新增

#### 4.5.4 剩余未定位（均未执行，优先级低）

精确 s/u 分辨：0x34/0xC9（f64→int 截断对）、clz·ctz 对（0xD1/0xB5、0x8E/0x90）；完全未定位：f64.min/max、f32.abs、i64.extend_i32_u、i64.extend16_s/32_s/u、f32/f64.load、f32/f64.store、else、unreachable、select i64/f32、f32/f64.trunc_sat 归属细分（在 0x88 的 12 case 内）；LEB 前缀桩 6 个的下游语义。补全配方不变：handler → 选择子续接链 → （必要时）构造执行验证。

## 5. 当前结论与待查项

- ~~**H**~~：**已消解（2026-11-26）**——表无 patch，静态=运行时，堆指针为表副本（见 §4.1）
- **I**：sub_77FD04 属于通用宿主调用参数转换/桥接路径；执行量大不能据此把它认作密码运算。s1 的四变换和 AES-CBC 在 guest 字节码中，见分层文档。
- **J**：已将 s1 主链闭环为完整签名消息加 counter → SHA-256 → guest 四变换/AES/CRC → native 外层/Base64；与 sig 共用消息，sig 另作 SHA-256/GF 后处理。函数边界与 trace 行号见 [s1 分层文档](x-mini-s1-layers.md)。
- **K**：主函数字节码实际起点为 0x7c6f3f1573，0x…1574 是首 opcode 的立即数。已恢复主函数与 AES 函数的运行时代码，跨进程 8,576 个观测字节相同；reader 原始容器与 prepare 后代码的完整来源链仍另行追踪。
- **L**：撤销“39/39 执行项语义 100% 闭环”的旧表述。本次完整算法已纠正六个执行 opcode，其他静态分类仍须按完整路径验证；尤其不能把 handler 中的宿主调用当成 guest opcode 的语义。
