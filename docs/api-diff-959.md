# 9.58.0 → 9.59.0 分诊：风控面零变化

更新：2026-12-17。方法与 9.54→9.58 那次（Shared/xhs_update_958_docs/api-diff-958.md）
一致：dex 字符串池对称 diff（本次为纯 stdlib 实现，`tools/dex_string_diff.py`，不再依赖
androguard）+ 关键 so 逐字节 sha256。样本：APKPure 版 9.58.0(9580905) / 9.59.0(9590903)
base APK + 双方 `config.armeabi_v7a.apk`。

**样本边界（如实标注）**：APKPure 对 9.59.0 目前只上架了 v7a 变体包（196MB，
splits=base+v7a+xxhdpi），arm64 分包未出；dex 层与 ABI 无关可全量对拍，native 层
本次以 **v7a-vs-v7a** 同源对拍为证据。APKPure 9.58 有 3 个变体、9.59 只有 1 个，
arm64 上架后建议补一次 arm64 指纹复核；wire 级最终确认仍以真机抓包为准。

## 结论：A 档（实际接近「无改」）

`algorithm/apis/` 与 shield/x-mini 全部结论直接沿用，无需任何修改。72 项回归绿。

## dex 字符串池（ABI 无关，全量对拍）

| 类别 | 新增 | 移除 | 解读 |
|---|---|---|---|
| 域名 | 0 | 0 | edith/rec 主备域、xhscdn 全部保留 |
| `x-*`/`xy-*` 头 | 0 | 0 | 头集合无变化 |
| 静态 IP 池（w0b/b.java 8 IP） | 0 | 0 | 8/8 保留 |
| 核心端点 | 0 | 0 | v10/search/notes、homefeed、cold_start_config 等全部在 |
| 端点增删 | +20 | -5 | 全部业务面：agentspark AI 线扩张(+12)、creator 数据、note board、friends_feed；下线 relatedfeed v6、face_id×2、graffiti_pens |
| 关键参数 | — | — | xsec_token/search_id/session_id/xy-direction/x-legacy-sid 两版同在 |
| 腾讯 KYC URL | 0 | 6 | idasc-kyc/qcloud 系全部移除（与人脸核身下线配套） |

## native so（v7a-vs-v7a 逐字节 sha256，159 → 151 个）

| 组件 | 变化 | 解读 |
|---|---|---|
| `libxyass.so` | **逐字节一致** (62f26e86…) | shield 签名算法层未动，结论整批沿用 |
| `libtiny.so` / `libtinyd.so` | **逐字节一致** (38f4af40 / 7b0357b4) | x-mini sig/s1/mua 链未动 |
| `libunicore.so` | **逐字节一致** (bfa1d8a6) | — |
| `libsecurebase.so` / `libSystemHealer.so` / `libcapahook.so` / `libopen_hook.so` / `libloghook(_api30).so` / `libxdl.so` / `libshadowhook.so` | **逐字节一致** | 环境检测/hook 对抗面未动 |
| `libturingmfa.so` | **移除** | 腾讯第三方设备风控 SDK 下线，与 face_id 端点、KYC URL 移除互证；这是第三方 SDK 退场，不是小红书自有协议变化 |
| `libYTCommonLiveness.so` / `libkyctoolkit.so` / `libliteavsdk.so` / `libtxffmpeg.so` / `libtxsoundtouch.so` / `libweconvert.so` / `libweyuv.so` | **移除** | 同上：腾讯音视频/核身全家桶退场 |
| `libares.so` / `libaudio_effect_shared.so` / `libopendecoder.so` / `libopenrender.so` / `libreddownload.so` / `libredplayer.so` / `libredstrategycenter.so` | 变了 | 播放器/媒体栈例行更新，不参与请求签名 |
| `libargus.so`（arm64-only） | 本次通道无法对拍 | v7a 无此库；按同构建源码推定未动，arm64 包上架后复核 |

## 9.58 → 9.59 的真变化（均非风控面）

1. agentspark AI 功能线大幅扩张（12 个新端点）；
2. 腾讯人脸核身/MFA 全家桶整体下线（SDK + 端点 + KYC 域名）；
3. 播放器栈例行升级。

## 后续动作

- 无需改代码、无需改 fixtures；版本水位已更新（`tools/version_baseline.json`）。
- APKPure 9.59 arm64 变体上架后：`sha256sum` 复核 libxyass/libtiny/libargus 一眼即可。
- 证据材料：/tmp/opencode/xhs_apk/{libs958_v7a,libs959_v7a}（会话盘，不入库）。
