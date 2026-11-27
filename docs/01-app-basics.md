# 小红书 APK 应用基础信息

> 分析对象: `artifacts/小红书.apk`（187,846,799 字节）
> 分析工具: jadx 1.5.6 全量反编译 → `artifacts/jadx_out`（150,912 个 .java，927/153,962 类反编译失败，损耗 0.6%）
> 生成日期: 2026-11-25
>
> 除标注 `[推测]` 外，本文所有数据均来自 jadx 产出的静态证据，来源文件以相对路径标注。

## 1. 应用标识

| 项 | 值 | 来源 |
|---|---|---|
| 包名 | `com.xingin.xhs` | `resources/AndroidManifest.xml` |
| 版本名 | **9.54.0** | 同上 `android:versionName` |
| 版本号 | 9540805 | 同上 `android:versionCode` |
| 应用名 (label) | `rednote`（国际化品牌名） | `res/values/strings.xml: _0_resource_name_obfuscated_res_0x7f110c0f` |
| minSdk / targetSdk | 21 / 36（Android 16 编译） | Manifest `uses-sdk` |
| Application 类 | `com.xingin.xhs.app.XhsApplication` | Manifest `<application android:name>` |
| 桌面入口 | `com.xingin.xhs.index.v2.IndexActivityV2`（MAIN + LAUNCHER，Manifest L401-414） | Manifest |
| ABI | 仅 **arm64-v8a**（不含 32 位库） | `resources/lib/` 目录 |

值得注意的 application 属性（Manifest L10-30 一带）：

- `allowBackup="false"`、`largeHeap="true"`
- `usesCleartextTraffic="true"` — 允许明文 HTTP（部分自研链路或三方 SDK 依赖）
- `usesNonSdkApi="true"` — 使用非公开 SDK API（平台级应用待遇）
- `allowNativeHeapPointerTagging="false"` — 关闭 Android 11+ 指针 tagging，典型原因是兼容 native 层保护/旧内存操作代码
- `requestLegacyExternalStorage="true"`

## 2. 签名信息

`keytool -printcert -jarfile` 输出（v1/JAR 签名）：

| 项 | 值 |
|---|---|
| 主题/发布者 | `CN=xiaohongshu, OU=xingin, O=xingin, L=shanghai, ST=shanghai, C=86`（自签名） |
| 有效期 | 2014-07-16 ~ 2039-07-10 |
| SHA-1 | `4A:E9:49:B4:43:ED:2E:33:B7:1F:02:4A:F9:EF:24:FF:14:F2:E4:D0` |
| SHA-256 | `F3:75:F0:F6:AF:7C:94:C3:64:B3:5C:D6:F6:A6:6D:64:AE:FA:E6:6E:32:F9:35:B4:87:73:C0:FA:AD:04:C1:21` |
| 算法 | SHA1withRSA + 1024 位 RSA（keytool 标记为弱算法） |

注：keytool 只展示了 v1 签名。现代上架 APK 通常同时带 v2/v3 scheme（存于 APK signing block），本轮未单独验证 `[未验证]`。

## 3. 权限（103 条 uses-permission）

按敏感度分组摘录（完整清单见 Manifest）：

- **位置**: ACCESS_FINE/COARSE/BACKGROUND_LOCATION、ACCESS_MEDIA_LOCATION、RECEIVE_GEOFENCE_REPORT
- **个人数据**: READ/WRITE_CALENDAR、READ_CONTACTS、GET_ACCOUNTS、READ_MEDIA_*（图/音/视频）、READ_MEDIA_VISUAL_USER_SELECTED
- **硬件采集**: CAMERA、RECORD_AUDIO、BLUETOOTH_CONNECT、NFC、USE_BIOMETRIC
- **系统敏感**: SYSTEM_ALERT_WINDOW、REQUEST_INSTALL_PACKAGES、REQUEST_DELETE_PACKAGES、WRITE_SETTINGS、SCHEDULE_EXACT_ALARM、FOREGROUND_SERVICE_*（5 种）
- **厂商 OAID/推送生态**: 华为/荣耀/小米/OPPO(coloros,oplus,heytap)/vivo/魅族/三星/华硕 各家标识与推送权限，`com.nemu.oaid`、`freemme.permission.msa` 等
- **自有权限**: `com.xingin.xhs.push.permission.MESSAGE`、`...JPUSH_MESSAGE`、`...MIPUSH_RECEIVE`、`...PROCESS_SUPERVISOR`、`...manual.dump` 等

## 4. 组件统计（Manifest 计数）

| 组件 | 数量 | 备注 |
|---|---|---|
| activity | 757 | 含 `LoginDelaySplashActivity`、`antispam.RestrictAccessActivity` |
| activity-alias | 1 | |
| service | 173 | |
| receiver | 80 | |
| provider | 25 | `XhsAppDelegateProvider`、`fileprovider`、`getui.gtc.provider`、`huawei.push.provider`、`androidx-startup` 等 |
| meta-data | 191 | |
| exported="true" | 200 处 | 攻击面较大，后续可单独梳理 |
| uses-library | 9 | 含 `libOpenCL.so`（required=false） |

`<queries>` 声明了两大探测目标：

1. 厂商设备 ID 服务（samsung/coolpad/heytap/huawei/hihonor/asus/zui 的 deviceid 服务）→ OAID 获取
2. 支付相关 App（unionpay、各银行 App、`com.forms` 等）→ 支付环境探测

深链 URI scheme：`xhsdiscover`（主深链）、`https`（App Links）、`market`、`tbopen`（淘宝跳转）、`tencent100507190`（QQ 互联）、`qnpr8hbhw393f9`（随机串 scheme，`[推测]` 安全/反爬相关，待验证）。

## 5. 代码结构

### 5.1 总体

- jadx 产出 150,912 个 .java，顶层包 **14,034 个**
- 顶层真实包：`com`(40,236 文件)、`androidx`(3,104)、`cn`(768)、`kotlin`(662)、`org`(657)、`android`(623)、`io`、`okhttp3` 等
- 其余绝大多数是 R8 全量 repackage 产生的短混淆包名（`nf2`、`c`、`iy4`、`la6`…），**Java 层强混淆**
- 资源名同步混淆（AndResGuard 风格 `_0_resource_name_obfuscated_res_0x7f110c0f`）

### 5.2 com/ 下第三方 SDK（72 个）

字节系(bytedance: bytehook 等)、阿里系(alibaba/alipay)、腾讯(tencent)、银联(unionpay)、Facebook/React(facebook)、Google、个推(getui/igexin)、新浪(sina)、快手(kwai)、Shopify、Uber、微信 Matrix 生态，以及华为/荣耀/小米/OPPO/vivo/魅族/三星各厂商 SDK；另有 `zuoyebang`、`contrarywind` 等。

### 5.3 com.xingin 业务模块（261 个，按 .java 数排序 Top15）

| 模块 | 文件数 | 推断职能 |
|---|---|---|
| capa | 5,457 | `capahook.so` 对应，`[推测]` 安全/风控 SDK |
| alpha | 2,541 | `[推测]` A/B 与配置 |
| matrix | 2,341 | 微信 Matrix 性能监控 |
| spi | 2,163 | 内部 SPI 插件层 |
| im | 2,109 | 私信 |
| commercial | 1,806 | 商业化 |
| xhs | 1,400 | 主业务 |
| entities | 1,280 | 数据实体 |
| alioth | 1,020 | `[推测]` 动态化容器（名称待验证） |
| trade_bcim | 837 | 交易 |
| arch | 801 | 架构基座 |
| net | 777 | 网络层 |
| dots | 708 | `[推测]` 埋点 |
| advert | 669 | 广告 |
| redview | 443 | 渲染 |

模块职能列为按命名推断 `[推测]`，未逐一验证。

## 6. Native 库（161 个 .so，仅 arm64-v8a）

按职能分类（文件名直接证据，职能为命名推断）：

| 类别 | 库 |
|---|---|
| **安全/保护（重点关注）** | `libdexvmp.so`（dex VMP）、`libSystemHealer.so`、`libargus.so`、`libentryexpro.so`、`libcapahook.so`、`libxhs_unwind.so`、`libxEF4.so`、`libbytehook.so`（PLT hook 框架） |
| 自研网络 xy 系列 | `libxyasf/libxyhttpdns/libxysponge_core/libxy_configcenter/libxy_experiment/libxylog/libxyfiletransfer`、`libxhslonglink`（长连接）、`libxybspatch/libxhs_bsdiff`（热修复差分） |
| **签名/风控（更正归类）** | `libxyass.so` —— 并非"自研网络"：它是 `com.xingin.shield.http`（XhsHttpInterceptor / x-mini 头、X25519 SSK）的实现库（docs/02 §2 证据），765KB |
| 网络栈 | `libcronet.114.0.5735.38.so`（Chromium 114 网络栈）、`libhttpdns.so`、`libares.so` |
| JS 跨端 | `libhermes/libhermes_executor/libjscexecutor/libfb/libfbjni/libfolly_runtime/libturbomodulejsijni/libfabricjni`（React Native Hermes + Fabric）、`libj2v8.so`、`libyoga.so` |
| 媒体/渲染 | `libRed3DGRender.so`、`libgpuimage-library.so`、`libheif/libxyheif`、`libstatic-webp`、`libgifimage`、`libimagepipeline`、`libfreetype` |
| 监控/APM | `libtrace-canary.so`（微信 Matrix）、`libtailor.so`、`libtiny/libtinyd` |
| 三方定位/推送 | `libtencentloc.so`、`libweibosdkcore.so`、`libjcore300.so`（极光） |
| 其他 | `libun7zip`、`libxdl`、`libapkpatch`、`libaudio_effect_shared` 等 |

## 7. Assets 要点（`resources/assets/`）

- **`c4d121c215evx1s51d.dex`（940 字节，真实 Dalvik dex v035）** — 微型 dex，`[推测]` 完整性校验标记或类加载占位，待用 jadx 单独反编译验证
- `grs_sp.bks`、`hmsrootcas.bks`、`hmsincas.bks` — 华为 GRS/证书库
- `baseline.prof` — Baseline Profile（AOT 预编译）
- `surprise_box_js_888_preset.js`、`xy_canvas_sdk.js` — JS 动态脚本
- 城市/表情/Lottie/字体等业务资源；`dexopt/`、`dynamic/`、`include/`、`jniLibs/` 目录

## 8. 技术栈小结

| 维度 | 结论 |
|---|---|
| 开发语言 | Java/Kotlin（大量 androidx/kotlin），核心逻辑有 native 层 |
| 跨端方案 | React Native（Hermes 引擎 + Fabric 渲染器）；V8 方案并存（libj2v8） |
| 热修复 | 差分补丁链路（bspatch/bsdiff so + assets 动态目录）`[推测]` |
| 监控 | 微信 Matrix（trace-canary + matrix 包 2,341 文件） |
| 推送 | 极光 JPush + 个推 + 各厂商通道 |
| 混淆 | R8 全模式 repackage + 资源名混淆；native 层有 VMP 类保护 |
| 风控 | capa（5,457 文件 + capahook.so）、antispam 组件、`[推测]` libargus 参与设备风控 |

## 9. 对逆向分析的提示

1. **Java 层强混淆**：定位功能建议从字符串常量、资源 ID（`0x7f...`）、Manifest 组件名（`com.xingin.*` 未混淆）三方交叉入手。
2. **核心防护在 native**：`libdexvmp`/`libSystemHealer`/`libargus` 是后续 IDA/Ghidra 分析优先级最高的目标；jadx 只覆盖 Java 层。
3. **攻击面**：200 处 exported 组件 + 25 个 provider + 6 个深链 scheme，可单独出一份组件攻击面清单。
4. **940 字节 assets dex** 与 `qnpr8hbhw393f9` scheme 是两个待解谜点。

## 附录：本文数据获取方式

```bash
# 反编译（已执行）
JAVA_OPTS="-Xms512m -Xmx16g" jadx -j 10 -d artifacts/jadx_out "artifacts/小红书.apk" 2>artifacts/jadx.log
# 签名
keytool -printcert -jarfile artifacts/小红书.apk
# 组件/权限统计（Manifest 元素为多行格式，grep 按元素名计数）
grep -c "<activity" artifacts/jadx_out/resources/AndroidManifest.xml
# 包文件数统计
find artifacts/jadx_out/sources -name '*.java' | awk -F'/sources/' '{split($2,a,"/"); print a[1]}' | sort | uniq -c | sort -rn
```
