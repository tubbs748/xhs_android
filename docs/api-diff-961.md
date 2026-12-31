# 9.60.2 → 9.61.0 分诊：风控面静态零变化，libxyass 三连逐字节一致，RN 框架整体重建

更新：2026-12-31。方法与 9.59→9.60.2 那次（[api-diff-960.md](api-diff-960.md)）一致：
`tools/dex_string_diff.py` 全 dex 字符串池对称 diff + 全量 so 逐字节 sha256。
样本：APKPure 版 9.60.2(9602904) / 9.61.0(9610905) base APK；native 用 9.61.0 `config.arm64_v8a.apk`（156 个 so）对 9.60.2 arm64 首拍基线（9602903）。

**样本边界（如实标注）**：
- 9.61.0 在 APKPure 仅上架 **arm64 变体**（vc=9610905，base+arm64+xxhdpi），v7a 未出；native 对拍为 **arm64-vs-arm64**（9.60.2 arm64 基线已存档，口径强于上轮 v7a）。dex 对拍用 base APK（dex 层与 ABI 无关）。
- wire 级最终确认仍以真机抓包为准；字符串级静态 diff 看不见参数语义级变化。

## 结论：A 档（同 9.59/9.60.2，风控面实际「无改」）

`algorithm/apis/`、shield、x-mini 结论整批沿用（x-mini 仍按「推定沿用」标注，见文末）。
72 项回归绿。无需改代码、无需改 fixtures。

## dex 字符串池（ABI 无关，全量对拍；strings 846,760 → 871,126，common 716,359）

新增/移除的 15.5 万/13 万条为混淆重命名的例行翻牌，逐类过滤后：

| 类别 | 新增 | 移除 | 解读 |
|---|---|---|---|
| 域名 | +2 | 0 | `music.xhscdn.com` / `sns-music.xhscdn.com`（音乐 CDN，业务面）；edith/rec 主备 4 域在位 |
| `x-*`/`xy-*` 头 | +5 | 0 | `x-mini-sig`/`x-mini-gid`/`x-mini-mua`/`x-b3-traceid`/`xy-platform-info` **头名串新出现在 dex 池**（Java 侧）；Java shield 类面 26==26 零增删、libxyass 未动 → 判为新容器（xhs.mp 小程序）引用，非签名算法变化（见「留意项」） |
| 静态 IP 池（w0b/b.java） | 0 | 0 | 8/8 全在位（removed 里 `3.0.3.5` 为版本号误配，非 IP） |
| 核心端点 | 0 | 0 | `params.py` 13 条路径逐条在位（含 4 条无前导斜杠的注解值形态）；`/api/sns/v1/user/activate` 在位 |
| 端点增删 | +71 | -0 | 全部业务面：**red_app 创作者平台**（~30 条：chat/completions、排行榜、邀请、包体 preload/pull、授权链）、**mp/red 小程序开放平台**（login/pay/authorize/get_phone/userinfo/check_session）、**ai-cover 模板/任务**（7 条）、pnv 登录挑战 ×2、rmp 直播/分享/支付、mini_tool 分享审核、store/oc 支付查询 |
| 关键参数 | — | — | xsec_token/search_id/session_id/xy-direction/x-legacy-sid/device_id 两版同在 |
| 其余 URL | +24 | 0 | `xhs.mp.base` 小程序容器（inject_onInit.js 等）、`kimi.moonshot.cn` 条款页（AI 合作方月之暗面）、跨年 annual-mv、wechatpay、静态素材 |

## native so（arm64-vs-arm64 逐字节 sha256，156 个：一致 86 / 变 68 / 增 2 / 删 1）

| 组件 | 变化 | 解读 |
|---|---|---|
| `libxyass.so` | **逐字节一致**（11d3a8fc… == 9.54 真机基线 == 9.60.2 arm64） | **shield 签名算法层连续三版（9.59→9.60.2→9.61.0）一个字节未动** |
| `libtiny.so` | **变了**（5d1bbc03→3b2ddea8，+4,496B/+0.05%） | x-mini native 载体连续第三版重建：串池全是代码字节（CFF/VM 保护），无明文变化；按惯例推定例行重建，**行为等价未经离线对拍证明** |
| `libtinyd.so` | **变了**（bce25ba9→2db67aa4，−6,256B） | 同上，伴 libtiny 重建 |
| `libunicore.so` | **一致**（570dc049…） | 上轮的 CI 重编未再现 |
| `libsecurebase`/`libSystemHealer`/`libcapahook`/`libxdl`/`libshadowhook`/`libshadowhook_nothing`/`libopen_hook`/`libblade`/`libargus`/`libfg`/`libmonitor`/`libxyasf`/`libeidjni`/`libInsightWrapper` | **逐字节一致** | 环境检测/hook 对抗面未动 |
| React Native 全家（libreact_render_* ×19、librrc_* ×9、hermes_executor、jscexecutor、jsi、folly、reactnativejni、reanimated 等，~45 个） | 变了 | **RN 框架整体升级重建**，本版 so 变化的大头；不参与请求签名 |
| `libfluxcore.so` | **新增**（1.6MB） | **FluxKit**：Rust+QuickJS 的 AI 生成 UI 原生运行时（`com.redbook.flux.runtime.bridge.*`、FluxA2uiNative nativeChartFrame，构建路径 `/Users/hebao/Codes/RedBook/FluxKit`）——9.60.2 业务端点里 AI 线的 native 落地，业务组件非风控 |
| `libchopper_v2.so` | **回归**（9.59 有→9.60.2 删→本版加回，a6e3c595…） | 媒体/传输栈反复横跳，非协议变化 |
| `libref4enc.so` | **移除**（9.60.2 刚新增又删） | 编码器试错，媒体栈 |
| `libredplayer`/`libreddownload`/`libredstrategycenter`/`libares`/`libkasa_sdk`(13MB)/`libzeusEngine`(22MB)/`libredintelligent_c`/`libfortunacore`/`libapi`/`libcronet.114` 等 | 变了 | 播放器/媒体/网络栈例行更新，不参与请求签名 |

## arm64 指纹基线更新（供下版对拍）

libxyass `11d3a8fc…`（不变）、libtiny `3b2ddea8…`、libtinyd `2db67aa4…`、libargus `340b3dca…`（不变）、
libunicore `570dc049…`（不变）；新增 libfluxcore `d5897b0f…`、libchopper_v2 `a6e3c595…`。
全量 156 项见会话盘 `/var/tmp/opencode/xhs_apk_9610/so_sha256_9610_arm64.json`。

## 9.60.2 → 9.61.0 的真变化（均非风控面）

1. **小程序开放平台落地**：mp/red 登录/支付/授权端点族 + `xhs.mp.base` 容器 URL；
2. **AI 线扩张**：red_app 创作者平台 + ai-cover + FluxKit 原生运行时（含 Kimi 条款链接）;
3. **RN 框架整体重建**（so 变化的 ~65%）；libtiny 一族连续第三版例行重建；
4. 音乐 CDN 两域、跨年活动页。

## 后续动作

- 无需改代码、无需改 fixtures；水位与分诊记录已入库（`tools/version_baseline.json`）。
- **x-mini 复核建议（延续 9.60.2，仍未闭合）**：libtiny/libtinyd 连续三版重建，静态证据始终指向例行重建，
  但 x-mini-sig/s1/mua 输出形状等价性需真机抓一包离线对拍；在此之前 x-mini 结论保持「推定沿用」。
- **留意项（本版新增观察点）**：`x-mini-sig`/`x-mini-gid`/`x-mini-mua` 头名串首次出现在 dex 池（Java 侧），
  与 mp/red 小程序端点族同版出现，判为新容器从 Java 侧引用头名；native 与 Java shield 类面均未动。
  下版若该组串继续扩散或伴随新 native 逻辑，需重估 x-mini 注入路径。
- v7a 变体上架后按惯例 `sha256sum` 复核（本轮结论均为 arm64-vs-arm64，口径不受影响）。
- 证据材料：`/var/tmp/opencode/xhs_apk_9610/`（双版 base APK、arm64 so + 指纹表、dex_diff，会话盘不入库）。
