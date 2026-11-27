# 目标接口清单：search / note 详情 / user（jadx 静态还原 + 联网实测）

更新：2026-11-27（同日完成联网实测，见文末「实测结果」）。样本：小红书 9.54.0（artifacts/jadx_out）。静态结论来自反编译；实测使用游客会话 recon3（Pixel 游客 sid）+ `inputs/s.xml` shield key。

## Retrofit 注解映射（wne 包）

| 注解 | 语义 | 证据 |
|---|---|---|
| `@wne.f(path)` | **GET** | `detailFeedPreload`(@f, @Query 参数) ↔ `detailFeedPreloadPost`(@o, @Field 参数) 成对；`dislike`(@f)/`dislikePost`(@o) 同路径成对，"Post" 后缀恒随 @o |
| `@wne.o(path)` | **POST**（参数可走 query 或 form） | 同上；`syncSearchHistory`(@o) 配 @wne.a=@Body |
| `@wne.b(path)` | DELETE（`deleteNoticeMessage`） | CommonNoteService.java:29 |
| `@wne.t("name")` | @Query（有 `encoded()`） | wne/t.java |
| `@wne.c("name")` | @Field（form body） | 与 @o 配对使用 |
| `@wne.u` / `@wne.x` | @QueryMap / FieldMap 类 | AliothServices `searchSnsNotesV10(@u Map, @x g0)` |
| `@wne.y` | @Url（动态 URL） | `dynamicNativeTabRequest` |
| `@h(mode=N)` / `@g(priority=HIGH)` | 请求元配置（缓存/优先级） | 多处 |

注：POST 接口的业务参数普遍走 **query string**（@t），body 常为空——与 homefeed 实测形态一致；x-mini 消息里 `sha256(body)` 对空 body 即 `sha256("")`。

## 主机（bed/b.java:16 全量域名族；ql6/a.java:9）

| 业务 | 主域 | 备用域族 |
|---|---|---|
| note/user/search 等 API | `https://edith.xiaohongshu.com` | edith.rnote.com |
| homefeed | `https://rec.xiaohongshu.com` | rec.rnote.com |
| 长连接 | edith 域 (r79/g.java "rtp") | — |

另有内置静态 IP 池：`w0b/b.java:26`（edith → 81.69.116.86/87/102, 119.45.249.52, 119.45.2.92, 1.13.12.27, 47.97.64.97/66.48, 114.55.236.88）。

## 1. 搜索接口

### 笔记搜索（主）：POST `api/sns/v10/search/notes`
`com/xingin/alioth/search/net/AliothServices.java:169`

```java
@wne.f("api/sns/v10/search/notes")   // GET-注解但为搜索主接口，wire 形态发送时验证
Observable<Response<k>> searchSnsNotesV10(@u Map<String,Object> map, @x g0 g0Var);
```
参数动态组装在 `mg0/e.java`（详见 docs/api-homefeed-search-recon.md §search）：keyword、search_id、session_id、tab_id、cursor、geo、location_permission、source、note_type、filters、sort、ext_params、api_extra、exp_infos 等（以 mg0/e 构建为准）。响应 `k` 含 items[]（每项带 `xsec_token`，是取 note 详情的必要输入）。

关联端点：`v10/search/videos`（AliothServices:179）、`v4/search/notes/recommend_info`(:82)、`v4/search/recommend`(:86)、`v2/search/filter`(:105)、`v1/search/queryrec/note`(:101)、`v1/search/hot_list`、`v10/search/extract/text`、`v10/search/history/sync`(:184)。

### 用户搜索：GET `/api/sns/v3/search/user`
`AliothServices.java:172`（`@wne.f` + 全 `@t` query，实测确认）

```
keyword, page, page_size, search_id, source, filters, api_extra, exp_infos, ext_params
```

## 2. Note 详情接口

**9.54.0 无独立 detail 端点**：唯一取笔记内容的入口是 preload，响应写入 notebase DB，详情页读 DB。

### POST/GET `/api/sns/v1/note/detailfeed/preload`
`com/xingin/notebase/notedetail/service/NoteDetailService.java:76-81`

```java
@f(preload)  Observable<n1> detailFeedPreload(@t("source"), @t("data"), @t("ext"));
@o(preloadPost) 同名，参数为 @c（form）
```
调用方 `com/xingin/matrix/detail/utils/NotePreLoadUtils.java:115`（`getPreloadUsePostMethod()` 二选一，默认 GET+query）。

`data` = JSON 数组（`com/xingin/entities/o1.java`，NotePreLoadUtils.java:444 构造序）：

```json
[{"id": "<note_id>", "type": "normal", "ext": "", "xsec_token": "<来源列表下发>", "biz_ext_json": null}]
```

- 默认值：`type="normal"`（视频为其他枚举值）、`ext=""`、`xsec_token` 空则传 `""`（构造器 4 位掩码）
- **`xsec_token` 必须来自来源接口响应**（homefeed/search/posted 列表的 item 内），不可自造
- `source` 取值：进入路径（如 "search"、"feed"、profile_source="posted"，见 gn0/d.java:51）
- 响应 `n1.a()` 为 `Map<note_id, note数据>`（NotePreLoadUtils.java:416 按 id 回填），支持批量

批量预取即一次传多个 `{id,...}` 对象。

## 3. User 接口

### 用户资料：GET `api/sns/v3/user/info`
`com/xingin/alpha/api/service/AlphaUserEdithService.java:15`（`@f`+`@t`，实测确认）

```
user_id, profile_page_head_exp   → Observable<UserInfo>
```

### 用户笔记列表（主页 posted tab）：GET `api/sns/v4/note/user/posted`
`com/xingin/matrix/profile/services/NoteServices.java:39`（全参版；`@f`+`@t`，实测确认）

```
user_id, sub_tag_id, cursor, num, use_cursor(bool), pin_note_id, pin_note_ids,
source, just_viewed_note_id, privacy_type, empty_state_mode, page_strategy(int)
+ @x FieldMap
```
精简版同路径（AlphaUserEdithService.java:18）：`user_id, cursor, num, sub_tag_id, use_cursor, pin_note_id, pin_note_ids, source`。响应 `x1`（含 items[] 每项带 xsec_token → 可继续取详情）。

变体：`/api/sns/v4/note/user/daily/posted`（DailyService.java:15，每日精选）。
profile tab 体系：`/api/sns/v2/user/tab/second_filter`；主页内搜索 `v1/note/user/page/search`、收藏搜索 `v1/user/collected/note/search`（newpage 包）。

### 用户关注/粉丝
`v1/user/followers` / `v1/user/followings`（GET, cursor 分页）。

## 4. 待验证（发送前须知）

1. ~~wire 方法确认~~ **已实测**（2026-11-27）：`@f` 全部为 **GET+query**；edith 对 v3/search/user、v3/user/info、v4/note/user/posted 的 POST 无路由（HTTP 404），GET 正常进业务层。
2. ~~shield 对 POST 的覆盖~~ **已实测**：POST 消息 = `path + raw_query + 7 头字典序 + body`（activate 461→业务层证实）；GET = `path + raw_query + 7 头`（无 body）。
3. `search_id`/`session_id`/`word_request_id` 等会话级 ID 的生成点未还原（搜索必须带；实测用 uuid4.hex 通过）。
4. xsec_token 生命周期（是否一次性/时效）未验证（homefeed 下发的 token 未在详情接口消费成功，见实测结果）。
5. 编辑推荐流 recommend 系接口的 `geo`/`exp_infos` 格式未还原。

## 实测结果（2026-11-27，游客会话 recon3）

环境：edith.xiaohongshu.com（search.xiaohongshu.com 已 404 弃用）；recon3 身份（游客 sid `session.17796913…`，当日仍有效）；shield key=`artifacts/emu_out/homefeed_python/inputs/s.xml`；脚本 `/tmp/endpoint_matrix.py`（GET 构造与 `harness/api_probe.py` search 全同）。

| 接口 | 方法 | HTTP | code | 结论 |
|---|---|---|---|---|
| v6/homefeed（rec 域） | GET | 200 | 0 | ✓ 8 notes，含 xsec_token/userid |
| v10/search/notes（keyword=旅行） | GET | 200 | 0 | ✓ 181–194KB items |
| **v3/search/user** | GET/POST | 200/404 | **-100** | ✗ 登录已过期 |
| **v3/user/info** | GET/POST | 200/404 | **-100** | ✗ 登录已过期 |
| **v4/note/user/posted** | GET/POST | 200/404 | **-100** | ✗ 登录已过期 |
| **v1/note/detailfeed/preload** | GET/POST | 200/200 | **-100** | ✗ 登录已过期 |

**边界判定**（构造 bug 已排除：同一套 wire/x-mini/shield 在 search/notes 上 code=0）：

- 四类用户域接口（用户搜索/资料/主页列表/笔记详情）**服务端要求已登录会话**；游客 sid 与无 sid（空 `x-legacy-sid`）同样 `-100`。
- 游客（匿名）会话的可见面 = **homefeed + 笔记搜索**。真机游客态确实会发 preload（recon3 抓包 2 次，POST 无 query 形态），但响应未捕获——与「app 游客点笔记弹登录墙」的行为一致。
- `xy-direction` 全部端点恒 `14`（含 POST）。
- 注：Pixel 游客 sid 当日对 feed/search 仍有效；新匿名 sid 签发（activate）被 -18001 风控拒绝（详见 docs/xy-headers-sources.md / 记忆 xhs-device-state）。

## 附：本清单之外的完整端点宇宙

`grep -rhoE '"/api/sns/[a-z0-9_/{}$.-]+"' jadx_out/sources | sort -u` ≈ 300+ 条（含 live/agentspark/inspiration/mappoi/questionnaire 等业务域）。上述仅目标三类。
