# libtiny 三版重建深分析:9.59 → 9.60.2 → 9.61.0 payload 级对拍

> 日期:2026-12-31。背景:9.60.2 与 9.61.0 两次分诊均发现 libtiny.so/libtinyd.so 连续重建(sha256 变化),当时按「串池纯代码字节、推定例行重建」降级处理,但行为等价性缺少证据,遗留待办为真机抓包复核。本篇用 init 全量模拟把证据往下推一层:直接解出各版内嵌载荷与解密字符串面逐版对拍。方法与工具:`tools/libtiny_emu/`(README 含验证状态),证据材料在会话盘 `/var/tmp/opencode/libtiny_deep/work/out/`(未入库)。

## 一、结论(TL;DR)

1. **三版重建是真实的活跃开发,不是无源码扰动**:native 核心版本串 `2.10.4 → 2.10.6 → 2.10.12 → 2.10.14` 逐版递进;9.60.2 新增 1 个 init 构造函数 + 1 个标记串 `sdswncxqwcgst` 及其消费代码;`.text` 尺寸漂移(+131KB / +5.7KB)。
2. **但可观测行为面零变化**:内嵌 Lua 启动包(`__p__`,12,787B)与两个 Lua 子块(3,040B / 1,216B)跨 9.54→9.58→9.60.2→9.61.0 **逐字节一致**(sha256 全等);9 条 `api/v1/*` 端点、反检测清单、守护 dex 名、JNI 注册项全部不变。
3. 对 x-mini 待决项的影响:libtiny 作为 x-mini 系列头的宿主框架(dvf/gch 族端点)静态证据已闭合到 payload 级;真机抓包复核从「建议尽快」降级为「例行」——libxyass 三版逐字节一致 + libtiny 行为面零变化,推定沿用的置信度显著提高。

## 二、样本与方法

| 版本 | 架构 | sha256(前16) | 来源 |
|---|---|---|---|
| 9.54.0 | arm64 | 931e1112fc21482a | Shared 案例库(文档基线) |
| 9.58.0 | arm64 | 8451cf7eaca36c78 | Shared 案例库(pcode 实验对象) |
| 9.59.0 | v7a | 38f4af402c51ad6a | APKPure(arm64 未上架) |
| 9.60.2 | arm64+v7a | 5d1bbc03… / e08be988… | APKPure |
| 9.61.0 | arm64 | 3b2ddea8f8fad087 | APKPure |

方法(pcode skill 五阶段主线的「先 diff 后分析」扩展):

1. **结构分诊**:节区指纹/动态符号/init_array 逐版 diff(`triage.py`)。
2. **init 全量模拟**:重写 init 驱动(当年 artifacts/scripts/tinyemu.py 已失传),基于案例库 `jni_emu.py` 的加载器扩展;9.54 复现已知真值后,四版对拍(`init_emu.py`)。
3. **字符串归属**:版本间每个新增/消失字符串定位到具体 init 项(`track_strings.py`)。
4. **消费方定位**:buffer 地址 → 镜像指针全局 → .text 引用(`find_xrefs.py`)。
5. **语义锚点**:JNI_OnLoad/ReginsterNatives 模拟捕获(复用 `tools/cff/jni_emu.py`)。

管线验证:9.54 副本解出的 `__p__` 启动包 sha256=`a3eb82eb9e984a389b9900bed6b28ab5be51c603ec4508a03595a2d435e127d2`,与 docs/03 §6.1 的记录**逐字节一致**;9 条 API 端点与 docs/03 §2.2 表完全一致。

## 三、结构分诊结果(阶段 1)

| 指标 | 9.54 | 9.58 | 9.60.2 | 9.61.0 |
|---|---|---|---|---|
| .text 尺寸 | 6,519,144 | 6,448,844 | 6,579,904 | 6,585,592 |
| .rodata 尺寸 | 74,432 | 74,796 | 75,148 | 75,148 |
| init_array 项数 | 89 | 89 | **90(+1)** | 90 |
| dynsym 总数 | 215 | 215 | **216(+1)** | 216 |
| dynsym 名称集差异 | — | =954 | +`pthread_mutex_trylock`(新导入) | =9602(名称集完全一致) |
| JNI_OnLoad | 0x199df4/3724B | 0x19aefc/3836B | 0x19e014/3716B | 0x19eaa4/3800B |

- v7a 链 9.59→9.60.2 同样 +1 init 项(90→91)、+1 dynsym(226→227),与 arm64 一致。
- 9.60.2→9.61.0:`.plt`/`.rela.plt` 尺寸不变、dynsym 名称集一致——外部接口面零扩张;`.rodata` 同尺寸不同内容。

JNI_OnLoad 结构指标(`function_metrics.py`,CFF 框架同构性):

| 版本 | 指令数 | BR 分发器 | BL 模板 | CSEL | RET | 常量池 | 助记符相似度(对前版) |
|---|---|---|---|---|---|---|---|
| 9.54 | 931 | 54 | 解密器×3+extern | 22 | 1 | — | — |
| 9.58 | 959 | 54 | 同上 | 24 | 1 | 重叠 8/110 | 0.089 |
| 9.60.2 | 929 | **53** | 同上 | 21 | 1 | 重叠 12/110 | 0.099 |
| 9.61.0 | 950 | 54 | 同上 | 24 | 1 | 重叠 11/106 | 0.128 |

常量池逐版轮换(重叠 7–11%),与案例库 9.54↔9.58 结论一致:**同一 CFF 框架的逐版重编译**,基于常量匹配的旧式签名脚本跨版本必然失效。

## 四、payload 级对拍(阶段 2,决定性证据)

`init_emu.py` 全量模拟后从堆中收集的解码产物:

| 产物 | 9.54 | 9.58 | 9.60.2 | 9.61.0 |
|---|---|---|---|---|
| `__p__` Lua 启动包(12,787B) | `a3eb82eb…` | **同 9.54** | **同 9.54** | **同 9.54** |
| Lua 子块 A(3,040B) | `dbff9481…` | 同 | 同 | 同 |
| Lua 子块 B(1,216B) | `310577bf…` | 同 | 同 | 同 |
| 堆字符串条数 | 361 | 361 | 362 | 362 |

即:**pull_ramos/push_banks 任务调度逻辑、utils.json、edith host 选择、RSA/AES 任务框架——从 9.54 到 9.61.0 一个字节都没动过。**

堆字符串集合的版本间差异(全集 diff):

| 版本对 | 差异 |
|---|---|
| 954→958 | `2.10.4` → `2.10.6` |
| 958→9602 | `2.10.6` → `2.10.12`,**新增 `sdswncxqwcgst`** |
| 9602→9610 | `2.10.12` → `2.10.14` |

不变项(逐串核对):9 条 `api/v1/*` 端点(dvf/gch/vat/vav/vab 族完整)、反检测清单(magisk/zygisk/riru/xposed/…)、守护 dex 名 `fd2x1e4e2x3f1v2b1s.dex`、小米推送凭证、Lua 桥与 crypt 表函数名、`android.hardware.camera.flash`、`application/json`。

## 五、9.60.2 新增项的定位(阶段 3)

标记串族 `sdswncxqwcbt2 / sdswncxqwcgg / sdswncxqwcgst`(同前缀命名空间,密文存储,明文不出现在任何包内):

- 9.54/9.58:两个成员,由 init 项 5/6 解出;9.60.2 起:三个成员——**新 init 构造函数插在标记串块与 API 端点块之间**(项 7),解出新成员 `sdswncxqwcgst`,后续端点块整体后移一位。
- 消费方(`find_xrefs.py`):三个标记串的指针全局落在相邻数据块(9602 副本 `0xbf1ad8–0xbf1b30` 一带,紧邻端点指针块),代码引用集中在 `0x5396xx–0x5397xx` 邻域——新成员与旧成员的消费者在同一代码区。该区域访问走计算地址(无直接 ADRP+ADD 指向全局本体),与 docs/05 记载的编码地址混淆手法一致。
- 语义:12 字符小写随机样 token,离线无法确证用途(候选:远端配置 flag / Lua 任务名 / 内部标记)。诚实口径:**存在性与代码接线已证实,用途未证实。**

JNI 语义锚点(复用 `tools/cff/jni_emu.py`):

| 库 | 9.60.2 | 9.61.0 |
|---|---|---|
| libtiny | class `com/xingin/tiny/internal/t`,method `a`,sig `(I[Ljava/lang/Object;)Ljava/lang/Object;`,ret `0x10006`,native `0x16c6fc` | 同左,native `0x16c9b4`(平移 700B) |
| libtinyd | class `com/xingin/tiny/daemon/d`(+Object/Integer/Long/Float/Boolean),同 sig,ret `0x10006`,native `0xc82c` | 同左,native `0xc4cc`(缩小 864B) |

与 9.54/9.58 文档锚点完全同构。

## 六、对分诊结论与待决项的影响

1. 9.60.2/9.61.0 两轮分诊的「libtiny 推定例行重建」修正为:**「活跃开发下的重建,行为面(payload/字符串/JNI/CFF 框架)静态零变化;9.60.2 净增 1 个标记串及其消费代码」**。分档结论 A 档不变。
2. 遗留待办「真机抓包复核 x-mini 输出形状」:**降级为例行验证**。理由:签名算法载体 libxyass 三版逐字节一致;libtiny 作为 dvf/gch 宿主框架的载荷与字符串面已证明冻结;新增标记串属于配置/标记层,无协议面证据。
3. 下版分诊新增一道检查:`init_emu.py` 对新版跑一遍,对拍 `__p__` 启动包 sha(`a3eb82eb…`)与堆字符串集 diff——若启动包变了才是真正的行为变化信号(报 B 档以上)。

## 七、边界与未覆盖(诚实口径)

- **v7a 未做深模拟**:9.59/9.60.2 v7a 仅结构分诊(+1 init 项与 arm64 一致);ARM32 驱动未写,如需 v7a 结论需补 32 位变体。
- **init 项 39/40(native 版本串所在项)在 Unicorn 中异常退出**:字符串解出后才失败,四版同位一致,判为模拟器指令覆盖问题(docs 时期驱动曾 89/89 返回);不影响其余产物,但该函数完整行为未在本管线中覆盖。
- **WASM 业务模块未提取**:reader 的运行时来源在 9.54 时期即未闭环(docs/03 §7),本管线同样拿不到;能证明的是 Lua 层与字符串层冻结,WASM 层不可静态取证。
- **`sdswncxqwcgst` 用途未证实**(见 §5)。
- 渠道局限:全部为 APKPure 副本,与官方商店包的构建布局差异按 docs/02 惯例标注。
- 堆字符串条数(361)与 docs 时期记录(641)口径不同(收集方法不同),版本间对比使用同口径,不受影响。

## 八、证据与复现

- 工具:`tools/libtiny_emu/`(README 含用法与验证状态)。
- 会话盘证据:`/var/tmp/opencode/libtiny_deep/work/`——`out/init_*.json`(四版全量模拟产物)、`out/attr_*.json`(字符串归属)、`out/blobs/`(解码 Lua 载荷)、`out/jni_*.json`(JNI 捕获)、`out/jni_metrics.json`、`out_triage.json`(结构分诊)。
- 复现顺序:`triage.py` → `init_emu.py`(每版) → `track_strings.py`(每版) → `function_metrics.py` → `find_xrefs.py`。
