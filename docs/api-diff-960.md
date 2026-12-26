# 9.59.0 → 9.60.2 分诊：风控面静态零变化，libxyass 双口径逐字节一致

更新：2026-12-26。方法与 9.58→9.59 那次（[api-diff-959.md](api-diff-959.md)）一致：
`tools/dex_string_diff.py` 全 dex 字符串池对称 diff + 关键 so 逐字节 sha256。
样本：APKPure 版 9.59.0(9590903) / 9.60.2 base APK + 双方 `config.armeabi_v7a.apk`。

**样本边界（如实标注）**：
- 9.60.2 在 APKPure 上有两个变体：v7a（vc=9602904，base+v7a+xxhdpi）与 **arm64（vc=9602903，base+arm64+xxhdpi）**——arm64 首次上架，9.59 遗留的 arm64 复核本次闭合。两份 base.apk 内容不同（vc 字段差异），dex 对拍用 v7a 变体 base（dex 层与 ABI 无关）。
- native 层以 **v7a-vs-v7a** 逐字节对拍为主证据；arm64 仅对有 9.54 基线指纹的库可判（libxyass）。
- wire 级最终确认仍以真机抓包为准；字符串级静态 diff 看不见参数语义级变化。

## 结论：A 档（同 9.59，实际接近「无改」）

`algorithm/apis/` 与 shield 全部结论直接沿用；x-mini 结论沿用但带一个复核建议
（libtiny 一族本版重建，建议真机抓一包确认输出形状，见文末）。72 项回归绿。

## dex 字符串池（ABI 无关，全量对拍；strings 839,337 → 846,760，common 711,442）

新增/移除的 13.5 万/12.8 万条为混淆重命名的例行翻牌，逐类过滤后：

| 类别 | 新增 | 移除 | 解读 |
|---|---|---|---|
| 域名 | 0 | 0 | edith/rec 主备域（xiaohongshu/rnote）全部保留 |
| `x-*`/`xy-*` 头 | 1 | 0 | 新增业务头 `xy-luma`（非 shield 签名头，业务/实验面） |
| 静态 IP 池（w0b/b.java） | 0 | 0 | 池内 IP 零移除（removed 里唯一 `4.0.2.2` 为版本号误配） |
| 核心端点 | 0 | 0 | `params.py` 13 条路径逐条在位；主备域 4 域在位 |
| 端点增删 | +7 | -0 | 全部业务面：agentspark AI 扩张(+1)、地图 card、兴趣引导提交、直播表情快捷/跨年活动×2/直播商城购物袋氛围 |
| 关键参数 | — | — | xsec_token/search_id/session_id/xy-direction/x-legacy-sid/device_id 两版同在 |
| 腾讯 beacon | 0 | 1 | `otheve.beacon.qq.com` 上报 URL 移除，dex 内 beacon 串 1→0（腾讯系继续退场） |
| 其余 URL | +10 | 0 | xhscdn 静态资源（业务素材），edith host 正则一条（路由配置串） |

## native so（v7a-vs-v7a 逐字节 sha256，151 → 150 个：改 17 / 删 2 / 增 1）

| 组件 | 变化 | 解读 |
|---|---|---|
| `libxyass.so` | **逐字节一致** (v7a 62f26e86…；arm64 11d3a8fc… == 9.54 真机基线) | **shield 签名算法层自 9.54 以来一个字节未动**；9.59 遗留的 arm64 复核闭合 |
| `libtiny.so` | **变了** (38f4af40→e08be988, +16,800B/+0.26%) | x-mini native 载体重建：无明文串变化（CFF/VM 保护，串池全是代码字节），符号面无可见增删；按 docs 惯例（重建即常量池全换）推定例行重建，**行为等价未经离线对拍证明** |
| `libtinyd.so` | **变了** (7b0357b4→1ea954b8, −1,184B) | 同上，伴 libtiny 重建 |
| `libunicore.so` | **变了** (bfa1d8a6→7721af28, 字节数相同) | 唯一有意义串变化 = CI 构建路径 `/builds/yryVZV8Z/0/`→`/1/`（ffmpeg 例行重编译的直接证据） |
| `libsecurebase` / `libSystemHealer` / `libcapahook` / `libxdl` / `libshadowhook` | **逐字节一致** | 环境检测/hook 对抗面未动 |
| `libpag.so` / `libffavc.so` | **移除** | 腾讯 PAG 动画运行时退场（延续 9.59 的腾讯系退场），非协议变化 |
| `libref4enc.so` | **新增** | 编码器，媒体栈 |
| `libares`/`libredplayer`/`libredffmpeg`/`librednqe`/`libredpreload`/`libreddownload`/`libredstrategycenter`/`libopenrender`/`libaudio_effect_shared`/`libxyheif`/`libxyfiletransfer`/`libkasa_sdk`(+88KB)/`libcronet.114`(同版重编) | 变了 | 播放器/媒体/网络栈例行更新，不参与请求签名 |

## arm64 首拍基线（9.60.2 vc=9602903，155 个 so，供后续版本对拍）

libxyass `11d3a8fc…`（==9.54 基线）、libtiny `5d1bbc03…`（≠9.54 b5b85d75，与 v7a 重建互证）、
libtinyd `bce25ba9…`、libunicore `570dc049…`、libargus `340b3dca…`（arm64-only，首条指纹基线）。

## 9.59 → 9.60.2 的真变化（均非风控面）

1. 业务端点 +7（AI 线、地图、跨年活动、直播商城）；
2. 腾讯系继续退场（beacon 埋点 URL + PAG 动画库）；
3. libtiny 一族 + 媒体栈例行重建；
4. 新业务头 `xy-luma`。

## 后续动作

- 无需改代码、无需改 fixtures；水位与分诊记录已入库（`tools/version_baseline.json`）。
- **x-mini 复核建议（唯一未闭合项）**：libtiny/libtinyd 本版重建，静态证据指向例行重建
  （unicore CI 路径、体积微变、9.54↔9.58 常量池全换的既有惯例），但 x-mini-sig/s1/mua
  输出形状的等价性需真机抓一包离线对拍确认；在此之前 x-mini 结论按「推定沿用」标注。
- 混淆注解映射（f=GET/o=POST 等别名）本次未重提（无 hook 需求）；需要挂钩时按
  [api-endpoint-inventory.md](api-endpoint-inventory.md) 流程在新版重提。
- 证据材料：/var/tmp/opencode/xhs_apk_9602/{libs9602_v7a,libs9602_arm64,dex_diff,so_sha256_map.json}（会话盘，不入库）。
