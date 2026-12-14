# P-code 路线 CFF 去平坦化评估(9.58.0 实验)

> 实验由 ADA 执行(2026-12-14),本篇为入库版评估报告:全部数字已在主仓库 `tools/cff/` 复跑核验,其中静态 CFG 对拍口径经修正(见 §2/§3),与原始记录的差异均有 `tools/cff/evidence_9458/` 证据支撑。
>
> 分析对象:APKPure 版 `libtiny_9.58.0_apkpure.so` / `libtiny_9.54.0_apkpure.so`(纯静态,无网络请求)。工具链见 [tools/cff](../tools/cff/README.md)。

## 结论(TL;DR)

- **分析能力:P-code 路线优秀,但路径有界。** 基于 Ghidra SLEIGH P-code + Z3 符号执行的自研引擎(`cff_engine.py`)0.8s 完成 JNI_OnLoad 分析:70 contexts / 66 条 br 边 / 0 拒判边。入口寄存器播零使其路径有界——54 个 BR 站点静态可达 29 个,其余 25 个为冷路径。**不承认可跳过轨迹验证。**
- **直接发射:P-code 路线在纯静态下失败,且失败面比最初记录更宽。** 根因是函数内嵌套调用的字符串解密器不遵守 AAPCS、破坏 callee-saved x24;静态值传播的 invented target(错误具体目标)实测 **4 处**(0x19b62c / 0x19b840 / 0x19b9ac / 0x19bd78),不止最初定位的 0x19b840 一处。修正版 `verify_cfg.py` 已把这类问题变成显式 exit 1。
- **工程解:轨迹引导发射(`trace_unroll.py`)成功,是本工具链的默认路线。** 8 组合 × cold/hot 16 条真值轨迹 → 55 直线 run / 4668 B,51 个确定分发物化为 `B`,3 个分叉点按判别寄存器重建条件分发;差分矩阵 **16/16 全 PASS**(返回码 / abort 原因 / 栈保护 / FindClass / JNI 调用序列 / RegisterNatives 注册项含 native 偏移逐项一致)。
- **与旧 IDA BR-patch 脚本对比:P-code 语义精度高但工程链路长,且缺「执行真值」一环;轨迹引导补齐了它。** 建议流水线:P-code 做静态语义分析 → 模拟器真值轨迹做落地 → run 级物化 + 分叉点重建 → 差分矩阵闭环。

## 1. 锚点与证据

| 版本 | JNI_OnLoad | 函数大小 | RegisterNatives 注册项 | 证据 |
|---|---|---|---|---|
| 9.58.0 | `0x19aefc` | 3836 B / 959 insns | class `com/xingin/tiny/internal/t`,method `a`,sig `(I[Ljava/lang/Object;)Ljava/lang/Object;`,native `0x16aee8` | `evidence_9458/capture_958_raw.json` |
| 9.54.0 | `0x199df4` | 3724 B / 931 insns | 同上,native `0x16a608` | `evidence_9458/capture_954_raw.json` |

- 模拟器 JNIEnv 表:FindClass=6, RegisterNatives=215, GetJavaVM=219;JavaVM GetEnv=vm:6。
- 两版均返回 `0x10006`(JNI_VERSION_1_6),RegisterNatives count=1。
- 注意:APKPure 副本布局与真机基线(9.54 文档 JNI_OnLoad=`0x1B67F8`)不同,所有地址均在新副本上本地重推,不套用旧文档地址。

## 2. P-code 引擎(分析阶段)— 修正后的口径

输入:`evidence_9458/pcode_958_jni.jsonl`(Ghidra 12.2 SLEIGH 导出的结构化 P-code,959 条指令)。

引擎报告(`evidence_9458/engine_report.json`):analysis 0.8s / 41 次 solver 检查 / 70 contexts,72 edges(66 br + 3 cbr_fixed + 3 ret)/ 0 refuse / 0 cond_br。

**口径修正**:报告中的 `br_sites: 54` 是函数内 BR 指令的**静态计数**,不是引擎实际解析的站点数。引擎播零后路径有界,实际静态可达 29 个站点;`0 拒判`指已探索路径上无拒判,不等于「全部 54 个分发点已解析」。该边界已写入 `tools/cff/README.md`。

要点:

- 语义单源 = P-code;Z3 符号执行,CSEL/CSINV 保持 If() 关联决策;入口寄存器播具体零(证明分发状态不依赖入口寄存器,也带来路径有界)。
- 已可达站点的分发目标均为具体值;条件边自动判「行为无关」;全函数仅 1 条静态 B.cond(0x19b178,junk 跳下一条)。
- 修正版 `verify_cfg.py` 对拍真值:可达 29 站点中 20 个目标集全覆盖,7 个多路分发站点缺冷路径目标(欠近似,无错值),**4 个 invented target(硬失败)**,25 个站点纯冷路径不可达。invented 判定经 ADA `check_invented.py` 独立复核:`0x19b62c`/`0x19b840` 为纯错值,`0x19b9ac`/`0x19bd78` 为正确目标混入虚构目标。

## 3. 引擎直接发射的失败 — 根因分析

发射链(`evidence_9458/patch_958.json`,失败版保留作证据)在 Unicorn 回放中于深处读垃圾指针。逐级定位:

1. 发射链执行 21 个分发事件与原版完全一致;
2. 首个分歧点 0x19b840:引擎 x9=0x19babc,真值 x9=0x19badc;
3. 寄存器对拍发现 runtime x24=0xfbdc0e9c ≠ 代码常量 0xfc5c0e9c(差 0x8000000);
4. 全函数 x24 写点仅 3 处(初始化 0x19af34/0x19af50 + epilogue 恢复 0x19b188)→ 嵌套解密器(BL 0x1370d0,自身也是扁平化函数)不守 ABI,破坏 callee-saved x24;
5. 全量对拍(`verify_cfg.py`)显示同类 invented target 共 4 处,目标值均为分发器重入口(0x19badc/0x19babc 系),与 x24 污染一致——**这是纯静态值传播的原理性盲区,除非把被调函数也纳入不变形分析**。

## 4. 轨迹引导回退发射 — 默认路线

`trace_unroll.py`:8 组合 × cold/hot 共 16 条真值轨迹 → 合并为 run 级 CFG:

- 55 个直线 run,4668 B(原函数 3836 B),入口重定向 `0x19aefc → 0x2400000`;
- 54 个分发器中 51 个在其覆盖路径上为确定边,直接物化为 `B`;
- 3 个分叉分发点用判别寄存器重建条件分发(等值比较 + B.eq 链):
  - `0x19af88`:x8 六路(主分发器);
  - `0x19b0cc`:x2 二路(0x10006 → 成功返回 / 其它 → 错误路径);
  - `0x19b054`:x0 二路(0 → 继续 / 0x20000040 → 错误路径);
- 重定位:ADRP(imm21=immlo:immhi 拼接,含 rt_base 修正)、BL、LDR-literal(PC 相对);副本映射在 0x2400000(NEW_BASE 0x2000000 + 加载基址 0x400000)。

### 差分验证 — `evidence_9458/diff_matrix.json`:16/16 ALL PASS

矩阵:success / getenv∈{-1,-2,+1} / findclass=NULL / registernatives∈{-1,+1,INT_MIN},每个组合 cold+hot 两跑,比较:返回码、abort 原因、栈保护触发、FindClass 字符串、JNI 调用序列、注册项(class/name/sig/native 偏移逐字节一致)。

边界:产物只含被轨迹覆盖的路径(未覆盖的错误分支不在其中),循环展开;正确性由差分闭环背书,不由静态 CFG 背书。

## 5. 9.54.0 ↔ 9.58.0 函数级 diff — `evidence_9458/diff_9458.json`

| 指标 | 9.58.0 | 9.54.0 |
|---|---|---|
| 入口 / 大小 | 0x19aefc / 3836 B | 0x199df4 / 3724 B |
| 指令数 / BR 分发器 | 959 / 54 | 931 / 54 |
| CSEL / BL / RET | 24 / 7 / 1 | 22 / 7 / 1 |
| BL 目标(解密器×3 等) | 0x1370d0, 0x137204, 0x75a710 | 0x136588, 0x1366bc, 0x76ae60 |
| RegisterNatives native | 0x16aee8 | 0x16a608 |

- **混淆结构同构**:BR 数相同(54)、BL 调用模板相同(解密器 ×3 + extern ×4)、均为单 RET + 1 条 junk B.cond;整体为同一 CFF 框架的小版本演进(+28 B / +28 insns,+2 CSEL)。
- **混淆常量池几乎全换**:mov/movk 立即数重叠仅 8 个(958 独有 103 / 954 独有 101),助记符序列相似度 0.033 → 常量逐版本重生成。**基于常量匹配的旧式签名/patch 脚本跨版本失效;P-code 语义路线天然免疫**(同一引擎直接吃 9.54 的 jsonl 即可)。

## 6. 路线评估:P-code vs 旧 IDA BR-patch 脚本

**P-code 优势**

1. 语义权威:SLEIGH 精确解码/语义,无手写 insn 语义表;ADRP/CSEL/CSINV/CSET 等全部自动覆盖;
2. 分析自动化程度高:已可达站点 0 拒判,0.8s;
3. 免疫常量池轮换(见 §5),跨版本可复用;
4. 与验证解耦:恢复的 CFG 可对拍 Unicorn 真值,形成闭环(修正版 `verify_cfg.py`)。

**P-code 劣势(本次实测)**

1. 非 ABI 被调函数破坏 callee-saved 寄存器时,纯静态值传播会产生 invented target(4 处,见 §3)——纯静态发射不可信;IDA BR-patch 脚本按「运行时读寄存器值」工作,天然规避;
2. 工程链路长:varnode 空间偏移(IMAGE_BASE)、CBRANCH 终端目标、const 空间等多个 Ghidra 内部约定需要踩坑(已记录在引擎注释);
3. 播零路径有界:冷路径站点(25/54)静态不可达,必须靠真值轨迹补全。

**建议流水线(本次实际跑通)**:Ghidra P-code 静态语义分析 → 模拟器真值轨迹做路径/值落地 → run 级物化 + 分叉点判别寄存器重建条件分发 → 差分矩阵闭环验证。该流水线在 9.58.0 上 16/16 全 PASS,推广到后续版本仅需换锚点与每版本参数(清单见 `tools/cff/README.md`)。
