# libtiny CFF 去平坦化工具链(tools/cff)

对 libtiny 一族 `JNI_OnLoad` 的控制流扁平化(CFF)做静态恢复、轨迹引导清理与差分验证的完整工具链。已在 9.58.0(APKPure 副本)上全流程跑通,9.54.0 经函数级 diff 确认同构混淆框架,换锚点即可复用。评估报告见 [cff-pcode-958-evaluation](../../docs/cff-pcode-958-evaluation.md)。

## 工具清单

| 文件 | 作用 | 输入 → 输出 |
|---|---|---|
| `dump_pcode.py` | Ghidra/pyghidra 导出目标函数逐指令 P-code(流水线第 0 步) | `so` → 结构化 JSONL |
| `cff_engine.py` | P-code + Z3 符号执行引擎:恢复扁平化 CFG,解析分发目标;可选静态发射 | `so` + Ghidra P-code JSONL → CFG 报告 / patch |
| `trace_unroll.py` | 轨迹引导发射:以模拟器真值轨迹物化直线代码,分叉点按判别寄存器重建条件分发 | `so`(+ `jni_emu`)→ `patch_trace.json` |
| `diff_matrix.py` | 差分验证矩阵:原函数 vs 清理副本,8 组合 × cold/hot | `so` + patch(+ `jni_emu`)→ PASS/FAIL 矩阵 |
| `verify_cfg.py` | 静态 CFG ↔ Unicorn 真值轨迹对拍(子集语义 + invented-target 检测) | `so` + JSONL + `br_trace.json` → 覆盖率报告 |
| `diff_9458.py` | 9.54 ↔ 9.58 函数级结构 diff(常量池重叠率等) | 两个 `so` → diff JSON |
| `evidence_9458/` | 9.58.0 实验全部证据:真值轨迹、补丁、报告、P-code dump、invented 判定脚本 | — |

`jni_emu.py` 是配套的 JNI 环境模拟器(JNIEnv 表 / JavaVM GetEnv / abort / 栈保护),`trace_unroll.py` 与 `diff_matrix.py` 依赖它。

## 依赖

```sh
python3 -m venv .venv && .venv/bin/pip install z3-solver pyelftools unicorn capstone
```

P-code 导出另需 Ghidra 11+/12 与 pyghidra:`export GHIDRA_INSTALL_DIR=<Ghidra 安装目录>`,项目目录默认 `./.ghidra_proj`(可用 `CFF_GHIDRA_PROJ` 覆盖)。

## 流水线(9.58.0 实测命令)

```text
⓪ dump_pcode.py  Ghidra P-code 导出(jsonl)
   │
   ▼
① cff_engine.py  静态分析:0 拒判恢复可达分发目标(路径有界,见下方诚实边界)
   │
   ▼
② trace_unroll.py  真值轨迹物化:51 确定分发 → B,3 分叉点重建条件分发
   │
   ▼
③ diff_matrix.py  8 组合 × cold/hot 差分:16/16 ALL PASS
```

```sh
# ⓪ 导出 P-code(需 Ghidra;产出与 evidence_9458/pcode_958_jni.jsonl 同格式)
GHIDRA_INSTALL_DIR=/path/to/ghidra python3 dump_pcode.py libtiny.so \
    --entry 0x19aefc --size 3836 --out pcode_jni.jsonl

# ① 静态分析(复现 evidence_9458/engine_report.json )
python3 cff_engine.py libtiny.so pcode_958_jni.jsonl \
    --entry 0x19aefc --size 3836 --out engine_report.json
#    可选 --emit --patch-out/--code-out 做纯静态发射;
#    注意:非 ABI 被调函数会破坏 callee-saved 寄存器,静态发射在该类函数上不可信

# ② 静态 CFG 与真值对拍(exit 0 = 无 invented target)
python3 verify_cfg.py libtiny.so pcode_958_jni.jsonl br_trace.json 0x19aefc 3836

# ③ 轨迹引导发射(需 jni_emu.py 同目录;8 组合真值轨迹)
python3 trace_unroll.py libtiny.so --out-report trace_unroll_report.json \
    --patch-out patch_trace.json

# ④ 差分验证(注意:补丁经 PATCH 环境变量传入;patch_958.json 是失败版静态发射证据,勿用)
PATCH=evidence_9458/patch_trace.json python3 diff_matrix.py
```

## 每个版本必须改的参数

| 参数 | 位置 | 9.58.0 值 |
|---|---|---|
| 入口/大小 | `cff_engine.py --entry/--size`;`trace_unroll.py` 顶部 `ENTRY`/`SIZE`;`diff_matrix.py` 顶部 `ENTRY` | `0x19aefc` / `3836` |
| so 路径 | `verify_cfg.py` argv、`diff_matrix.py` 顶部 `SO`、`diff_9458.py` 顶部 `SO_958/SO_954` | 按本机 |
| 模拟器加载基址 | `trace_unroll.py` 顶部 `RT_BASE`/`NEW_BASE` | `0x400000` / `0x2000000` |
| RegisterNatives 锚点 | 由捕获脚本重新定位,勿套用旧地址 | native `0x16aee8` |

锚点必须在新副本上重新推导(如 RegisterNatives 捕获),不要沿用旧版本地址——APKPure 副本与真机基线布局不同,版与版之间也不同。

## 诚实边界(9.58.0 实测,复现于本目录)

- 纯静态引擎入口寄存器播零,路径有界:54 个 BR 站点中静态可达 29 个,其余 25 个为冷路径(真值轨迹覆盖);另有 7 个多路分发站点只解析出真值目标的子集(欠近似,无错值)。
- 非 ABI 嵌套解密器破坏 callee-saved x24,静态值传播产生 **4 处 invented target**:`0x19b62c`/`0x19b840` 为纯错值(目标集被错值整体替换),`0x19b9ac`/`0x19bd78` 为正确目标混入虚构目标。判定脚本见 `evidence_9458/check_invented.py`。`verify_cfg.py` 以 invented-target 检测把这类问题变成显式失败(exit 1),这就是最终产品改走轨迹引导发射的原因。
- `trace_unroll.py` 产物只含被轨迹覆盖的路径(错误分支不在其中);循环被展开。清洗副本的正确性由 `diff_matrix.py` 的 16/16 差分闭环背书,而不是由静态 CFG 背书。

## 证据索引(evidence_9458/)

| 文件 | 内容 |
|---|---|
| `engine_report.json` | 引擎分析报告(70 contexts / 66 br 边 / 0 拒判边) |
| `patch_958.json` / `pcode_958_jni.jsonl` | 纯静态发射证据(失败版,保留作根因记录)/ Ghidra P-code 导出 |
| `br_trace.json` | Unicorn 真值 BR 轨迹(16 run 聚合) |
| `check_invented.py` | invented target 逐站点判定脚本(复核 verify_cfg 结论) |
| `patch_trace.json` / `occ_table.json` / `trace_unroll_report.json` | 最终轨迹引导补丁(55 run / 4668 B)与 run 表 |
| `diff_matrix.json` | 16/16 ALL PASS 差分矩阵 |
| `capture_954_raw.json` / `capture_958_raw.json` | 两版 RegisterNatives 原始捕获 |
| `diff_9458.json` | 9.54 ↔ 9.58 函数级 diff |
