# 新版本分诊流程(new-version triage)

适用场景:小红书发布新版本后,利用本仓库已有结论快速判断「哪些直接沿用、哪些要重验、哪些要重做」。目标不是每次全量重分析,而是以最小代价确认旧结论是否仍然成立。

## 触发与发现

- 监控脚本:[../tools/version_monitor.py](../tools/version_monitor.py),数据源 Google Play 应用页(无需登录),基线 [../tools/version_baseline.json](../tools/version_baseline.json)。无变化退出码 0,新版本 2,抓取失败 1。
- OpenBot 例行任务「小红书版本监控」每日运行该脚本,发现新版本时在本聊天通报;无变化不打扰。
- 本仓库的分析基线是 **9.54.0 / build 9540805 / arm64**;`analyzed_version` 字段记录基线,`last_seen_play_version` 是已通知水位。

## 获取新版 APK

任选其一:

- Google Play 直下:`apkeep -a com.xingin.xhs -d google-play OUT_DIR/`(开源工具,需要一对 Google 账号凭据;凭据不入库,存本地)。
- 真机/模拟器:已装新版设备上 `pm path com.xingin.xhs` 后 `adb pull` 提取 base.apk。
- 第三方镜像(如 APKPure):二进制级分析(CFF、函数 diff)可用,但锚点必须在新副本上重推、不套用真机基线地址;wire 协议对拍仍以真机为准,镜像版不作协议结论依据。

拿到 APK 后先解包 libs,与基线版本的产物比对:

```sh
unzip -o xhs_new.apk 'lib/arm64-v8a/*' -d apk_new/
sha256sum apk_new/lib/arm64-v8a/*.so
# 基线指纹(来自 docs/shield-algorithm.md):
#   libxyass.so 11d3a8fcb53ae79efea71324a7754da6c7d7a45b2a027da0688f65fea44feb73
```

## 分诊三步

```text
新版 APK
 ├─ ① so 指纹比对:libxyass / libtiny 是否与基线一致
 │     ├─ 一致 ──► 结论整批沿用,只需更新 version_baseline 后收工
 │     └─ 不一致 ↓
 ├─ ② 协议层对拍:新版本真机抓一次请求,Python 离线重算签名头
 │     ├─ 逐字节一致 ► 算法未变,只修混淆名/hook 点(小时级)
 │     └─ 不一致 ──► 按 docs 方法论抓 trace 定位变化的层
 └─ ③ 更新仓库:tables.json / fixtures / docs / 基线,跑回归
```

**① so 指纹**:两个关键 so 的 SHA-256 与基线相同即整批沿用;不同则进入 ②。可进一步用 Ghidra/Bindiff 做函数级 diff,量化改动范围,决定走哪一档;libtiny 一族需要清理 CFF 时,直接用 [../tools/cff/](../tools/cff/README.md) 工具链(P-code 静态分析 → 轨迹引导发射 → 差分矩阵),经验与每版本参数清单见 [cff-pcode-958-evaluation.md](cff-pcode-958-evaluation.md)。

**② 协议层对拍**(版本无关的核心标尺):在新牌设备上抓一次真实请求,取其 shield 头与请求要素,用本仓库离线重算:

```sh
python3 -m algorithm shield \
  --prefs <新版 s.xml> --message <新版 message.bin> \
  --device-id <设备ID> --build <新版build> \
  --timestamp-ms <毫秒时间戳> --time-offset-ms <偏移>
```

对拍范围按需扩展:x-mini 四件套用 [../algorithm/tests/fixtures/](../algorithm/tests/fixtures/) 里的 native 向量方法在新版重新采集;activate 表单规则见 [user-activate.md](user-activate.md)。

**③ 三档判定**:

| 档 | 特征 | 工作量 | 动作 |
|---|---|---|---|
| A 小改 | so 变了但算法/常量不变;只有偏移地址、混淆类名变 | 小时级 | 重新定位 hook 点与混淆名映射,更新相关 docs 的偏移表 |
| B 中改 | 轮常量、s.xml 格式、摘要结构变化 | 天级 | 按 [shield-algorithm.md](shield-algorithm.md) / [02-libtiny-static-analysis.md](02-libtiny-static-analysis.md) 的 trace 工作流重提取对应层 |
| C 重写 | 保护方案整体更换(新 so、新协议形态) | 项目级 | 等效新项目,但方法论、工具链、对拍纪律全部沿用 |

## 已知脆弱点(每次都先查这里)

| 项 | 位置 | 失效方式 | 复验方法 |
|---|---|---|---|
| 混淆名映射(`wne.f`、`had.p`/`rjc.f.i` 等) | [api-endpoint-inventory.md](api-endpoint-inventory.md), [06-x-mini-entry-chain.md](06-x-mini-entry-chain.md) | 每版必变 | jadx 打开新版 grep 注解路径 |
| so 内偏移(如 `libxyass+0x6887c`) | docs 各篇 | 每版必变 | trace 重新定位,偏移本身不影响算法结论 |
| CFF 常量池(mov/movk 立即数) | libtiny 一族 | 每版全换(9.54↔9.58 仅 8/204 重叠),常量匹配式 patch 脚本跨版本必失效 | 用 [../tools/cff/](../tools/cff/) 的 P-code 语义路线,不匹配常量 |
| 轮常量 [tables.json](../algorithm/shield/tables.json) | shield 层 | 仅 B 档变 | 对拍即知 |
| Frida hook 点 | [lua-script-capture.md](lua-script-capture.md) 等 | 混淆名变化连带失效 | 按新混淆名重挂 |
| wire 协议形态 | docs 核心结论 | 风控兼容旧客户端,极少变 | ② 的一请求对拍 |

## 收尾:更新仓库

1. 新版对拍向量补进 `algorithm/tests/fixtures/`,72 项回归:`python3 -m unittest discover -s algorithm/tests -t .`
2. README「结论状态速览」按新证据改写,静态推断单独标注。
3. `tools/version_baseline.json` 的 `analyzed_version`/`analyzed_build` 更新为新基线;`last_seen_play_version` 已由脚本自动维护。
4. 中间版本可全部跳过:分诊永远是「老基线 vs 新版本」两点对比。
