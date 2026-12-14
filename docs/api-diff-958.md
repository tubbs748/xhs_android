# 9.58.0 接口层 diff(对照 9.54.0 基线)

更新:2026-12-14。方法:androguard 对两版 APK 全部 dex(含 assets/*.dex)做字符串池对称 diff,端点/域名/头部/IP 池逐类比对,配合 [api-endpoint-inventory](api-endpoint-inventory.md) 基线逐条复核。样本:APKPure 版 `com.xingin.xhs` 9.54.0 / 9.58.0(base APK,arm64)。字符串级静态 diff,wire 行为结论的边界见文末。

## TL;DR

- **核心协议接口零变化**:Python 客户端 `algorithm/apis/params.py` 全部 13 条路径、edith/rec 主备域、静态 IP 池 8 个 IP、`xy-*`/`x-legacy-*` 头名,两版完全一致。`algorithm/apis/` 无需任何修改。
- **签名层此前已证一致**(libxyass.so 逐字节相同,见 new-version-triage),**wire 风控面(shield 头、challenge 流、头部集合)无变化证据**。
- 变化全部在业务功能面:48 下线 / 49 新增端点,均不触及风控与核心读路径;风控 native 组件(libtiny 家族)有更新但混淆框架同构(见 [cff-pcode-958-evaluation](cff-pcode-958-evaluation.md))。
- 分诊判定:**接口层 = A 档(实际为「无改」)**,9.54 的协议结论全部直接沿用。

## 1. 核心端点逐条复核(两版共有)

| 端点 | 9.54 | 9.58 |
|---|---|---|
| `api/sns/v10/search/notes` | ✓ | ✓ |
| `api/sns/v10/search/videos` | ✓ | ✓ |
| `api/sns/v3/search/user` | ✓ | ✓ |
| `api/sns/v2/search/filter` / `v4/search/recommend` / `v4/search/notes/recommend_info` / `v1/search/queryrec/note` / `v1/search/hot_list` | ✓ | ✓ |
| `api/sns/v1/note/detailfeed/preload` | ✓ | ✓ |
| `api/sns/v5/note/comment/list` / `v1/note/imagefeed` | ✓ | ✓ |
| `api/sns/v3/user/info` / `v4/note/user/posted` | ✓ | ✓ |
| `v6/homefeed`(rec 域) | ✓ | ✓ |
| `cold_start_config`(shield 引导) | ✓ | ✓ |

域名族:`edith.xiaohongshu.com` / `edith.rnote.com` / `rec.xiaohongshu.com` / `rec.rnote.com` 两版一致;静态 IP 池(`w0b/b.java` 基线 8 个 IP:81.69.116.86/87/102、119.45.249.52、119.45.2.92、1.13.12.27、47.97.64.97、114.55.236.88)全部保留。

头部:字符串级 diff 无任何 `x-*`/`xy-*` 头增删;`xy-direction`、`x-legacy-{did,fid,sid,smid}` 两版同名同在。`x-mini-*` 头名不出现在 dex 字符串(运行期拼接/native 侧生成),两版一致地缺失,无变化信号。

## 2. 端点增删(48 下线 / 49 新增,均非核心)

**下线(业务功能退场)**:

| 簇 | 端点 | 判断 |
|---|---|---|
| 直播课 | `v1/live/course/*`(约 17 条)、`red/live/app/v1/course/*`(7 条)、`v2/live/course/buy` | 付费课程业务下线 |
| 商品页/皮肤 | `v1/page/goods/*`(15 条)、`v1/page/{basic_info,page_notes,...}` POI 系、`v1/search/entity_goods`、`v1/user/skin/*` | 商详/POI 页重构 |
| 其他 | `api/finance/redcoin/top_up/items`、`/api/sns/v1/page/goods/get_skin_*` | 充值入口调整 |

**新增(新功能,不触及核心协议)**:

| 簇 | 端点 | 判断 |
|---|---|---|
| AI 试衣/智能体 | `/api/sns/agentspark/*`(13 条:tryon 记录、travel_gui、diandian colortest) | 新业务线,自带新域名 travel-gui.xiaohongshu.com |
| 登录方式 | `v1/user/login/mp/get_qrcode`、`v1/user/login/qrcode/status` | 小程序扫码登录 |
| 短信上行 | `v1/system_service/uplink_sms/{template,result}` | 验证流程新增,风控相关度中等 |
| 搜索增强 | `v11/search/images/guesssearch`、`v4/search/recommend_prefetch` | 以图搜图猜搜、搜索预取 |
| 基建上报 | `api/global/v1/infra/vesta/{crash,session}/android/report`、`fe-resource-app.rnote.com`/`feresource` 资源分发 | 新遥测/配置通道 |
| 内容 | `inspiration/long_text_v2/*`、`v1/note/dailyfeed`、`v1/daily/*`、`capa/servicegw/rewrite/text` | 长文本(AI)、日签、AI 改写 |

注:9.58 新增大量 `idpf.org/readium.org` URL,来自新引入的 EPUB 阅读库(Readium,服务长文本功能),非业务端点。

## 3. 混淆名与 hook 锚点

- 业务服务类名**全部存活**,可直接复用为 jadx/Frida 锚点:`com/xingin/alioth/search/net/AliothServices`、`com/xingin/notebase/notedetail/service/NoteDetailService`、`com/xingin/alpha/api/service/AlphaUserEdithService`、`com/xingin/matrix/profile/services/NoteServices`;方法名同样存活(`detailFeedPreload`/`detailFeedPreloadPost`/`getUserNoteList`/`dislikeRecommend`)。
- **Retrofit 注解别名包 `wne` → `aae`,包名替换但类字母逐个保留**(dex 注解直读核验,样本 AliothServices 38 个方法注解 + 366 个参数注解):

| 注解 | 9.54 (`wne.*`) | 9.58 (`aae.*`) | AliothServices 出现次数 | 语义 |
|---|---|---|---|---|
| GET | `wne.f` | `aae.f` | ×28 | 同 9.54:preload GET 侧使用 |
| POST | `wne.o` | `aae.o` | ×10 | `detailFeedPreloadPost` 配对结构原样 |
| DELETE | `wne.b` | `aae.b` | — | `dislikeRecommend` |
| @Query | `wne.t` | `aae.t` | ×189 | 参数注解主力 |
| @Field | `wne.c` | `aae.c` | ×23 | form body |
| @QueryMap / @FieldMap | `wne.u` / `wne.x` | `aae.u` / `aae.x` | ×2 / ×2 | `searchSnsNotesV10(@u Map, @x g0)` 形态不变 |
| @Url | `wne.y` | `aae.y` | ×1 | 动态 URL |
| POST 标记 | —(未单列) | `aae.e` | ×5 | POST 变体上的附加标记,9.54 未记录 |
| 请求元配置 | `@h(mode=N)` / `@g(priority=…)` | `zzb.h {'mode'}` / `zzb.g {'priority'}` / `zzb.b` | ×5 / ×18 / ×1 | 同期语义 |

- **hook 点迁移成本 = 把旧文档里的 `wne.` 全文替换为 `aae.`**,其余映射逻辑不变。9.54 的注解映射方法论([api-endpoint-inventory](api-endpoint-inventory.md) §Retrofit 注解映射)直接适用。

## 4. 边界与后续

- 本篇为**字符串级静态 diff**:端点路径、域名、头名、IP 池的一致性已可判定;但参数语义级变化(如某接口新增必填参数)、xsec_token 生命周期、服务端策略变化,静态不可见。
- 建议下一步(分诊②的设备侧):一加7 上装 9.58.0 抓一次 homefeed/search 请求,与 9.54 离线重算做 wire 对拍,即可把「接口层无变化」从字符串级升级为行为级结论。
