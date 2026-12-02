# user/activate 接口检查与 Python 实现

实现位于 `algorithm/activate/`，CLI 为 `python3 -m algorithm activate`。完成表单构造、X25519 公钥、mua/sig/s1/shield、HTTPS、Cookie/gzip、业务响应解析与一次 mode-4 challenge 重试。运行时只依赖标准库。

当前验证结论：**原生 POST 消息与完整 shield 对拍通过。2026-12-02 恒定化实验首次完成从空设备到 sid/uid 的全过程（HTTP 200、code=0、真实 session/userid 签发，artifacts/emu_out/gid/forge/experiment-constancy-1/）**。此前 activate 恒 -18001 的根因是 shield 初始化握手缺失，不是表单字段或 x303/x302 漂移（同请求仅随机化这三个值的阴性对照同样成功，见 [x303-generator.md](x303-generator.md) §8）。

**2026-12-02 补（新 sid 业务面）**：签发的两条 session（同 uid，服务端重复 activate 轮换补发）在 ~25 分钟后对 homefeed/search 全部不可用——sid A 双端 `-100 登录已过期`，sid B homefeed `461/300011+Verifytype:290` 风控验证墙、search -100。activate 响应的游客策略（guest_note_limit=12 等）表明权限正常，判定发生在会话/风控层。双 activate（6 秒内）与同设备多 sid 快速探测是否自伤、以及伪造指纹 session 是否签发即隔离，尚未分辨；干净单次周期实验待做（详见 x303-generator.md §8）。

**2026-12-02 补（D2/D3 破墙）**：D2 纯净设备单次 activate 仍撞 300011 → **自伤假设证伪，签发即标记**。D3 把 bootstrap 移到 native 首请求位置（GET cold_start_config，mode-0→406→mode-4 challenge→重试，请求带 SSK 公钥）后 activate 恰好一次，5 秒后 **homefeed 200（10 notes）+ search 200（18 真实笔记）双通——300011 未触发，物理机等效的匿名注册周期首次走通**（experiment-clean-cycle-2/，详见 x303-generator.md §8 第 5-6 条）。与 D2 的唯一 wire 差异是 cold_start_config 引导位置+SSK 公钥请求，机制归因待复现确认。D3b（同日，experiment-clean-cycle-3/）在全新三星 S23 系列指纹上完全复现（homefeed 200/10 notes + search 200/18 notes）——**机制归因成立，设备系列不是变量**；设备系列切换用 `artifacts/harness/device_profiles.py`（`--device samsung-s23`，register/profile/mua/UA 四面一致化）。

## GLM 的 Xiaomi 联网记录与复核修正

GLM 在 `/tmp/xiaomi_anon`、`/tmp/xiaomi_anon2` 等目录保存了构造设备数据的联网实验。后期 activate 记录为 HTTP 200、`code=-18001`，没有 session/userid；前置接口返回成功或得到 gid/uniform_id，不能证明匿名账号已建立。

2026-11-27 重新审计 9 份 `xiaomi*.py` 及保存文件，详见 [Xiaomi 匿名注册脚本审计](xiaomi-anonymous-registration-audit.md)。四份完整后期请求的 FormBody、x-mini-sig、x-mini-s1 和 mode-4 shield 离线重算一致，但有以下未解决差异：

- `native_mirror` 删除 shield 模拟无缓存；原始 native 实测会发送 mode 0、零摘要的 shield，两者并不等价。
- v2/v3/anon2 保存的原始 challenge 解包为 mode 1，XML 却被脚本重建为 mode 4。key 相同不能证明模式可互换，也不能称为“原样写回”。
- x185/x302/x303 等仍含未经原始生成逻辑验证的替代值。随机私钥对随机数据产生的 ECDSA 签名，不等价于已还原 App 的 x303。
- 已保存后期请求中的 after_register 均为 false；A/B 变体脚本虽存在，本次检查未发现对应结果文件。

因此撤回本节此前的“与构造无关、只剩环境/策略”“shield/s.xml 谱系与设备关联均已排除”“无盾请求与 native 逐字节同形”等判断。现有材料确认失败结果，尚不足以定位单一服务端拒绝原因。mode-0 初始化实验与自动重试见 [shield 初始化文档](shield-initialization.md#空缓存初始化与是否存在专门接口)。**2026-12-02 补：mode-0 盾头首发 → 406 → 装载下发 key 同客户端重试已是实测可用的完整握手；规范 bootstrap 下服务端下发的是 mode-4 challenge（旧脚本的 mode-1 是删盾头/畸形盾引出的“重确认”症状）。mode-1 的原生消费分支仍未还原，但已知不再是匿名签发的必经路径。**

无 sid 的 device_params_info 和搜索样本返回 -100；带旧 sid 的启动顺序不能直接当作首次无身份启动顺序，更不能据此证明所有设备、所有版本的服务端策略。端点观测另见 [接口清单](api-endpoint-inventory.md)。

## GLM 脚本的问题与证据边界

检查了 `/tmp/xiaomi_activate.py` 与较新的 `/tmp/xiaomi_v3_e2e.py`，保留原文件不覆盖，新实现放进算法包。

| 问题 | 检查结果与新实现 |
|---|---|
| 旧版试猜 POST 摘要拼接 | 旧脚本依次尝试不带 body、body 在前、body 在后、仅 body。已用原生签名器确认本次 FormBody 路径是 path + 选定 header 值 + body |
| 普通 `urlencode` 与 OkHttp 表单不同 | OkHttp 的空格为 `%20`、`~` 为 `%7E`、`*` 保留；实现专门的 FormBody 编码。差异不单独证明服务端拒绝的原因：实际发送与签名使用相同字节仍是必要条件 |
| 身份混用 | 旧版 `xy-platform-info.deviceId` 使用 did32，而 shield 外层使用 UUID。新实现两处均使用显式 `common.deviceId`，并检查 form.did_cur_value 与 common.did 一致 |
| mode 强行改写 | v3 的 `ter_str_key()` 取 mode 1/4 的 key，`save_sxml()` 一律重建为 mode 4。这不是 native 的原样写回行为；同一 key 不代表 mode 可以互换。新实现保留响应原文，mode 1 明确终止自动重试 |
| homefeed 上下文写死 | `xy-direction=14`、`point=601`、NQE 等不应无证据搬到 activate。新接口接收 `unsigned_headers`，不提供这些默认值 |
| 成功标准 | v3 保存的 `activate-response.json` 为 `success:false, code:-18001`，没有 session/userid。不能把 HTTP 成功或“拿到 JSON”当作激活成功；也不能仅凭该错误认定一定是签名错 |
| 32B account SSK 与 shield key | 新版 Java 响应中的 ssk 属于另外的 account exchange。本实现保留原始响应及独立 exchange 私钥，不把 ssk 直接塞入 mode-4 的 64B key |

旧版还会在模块导入时读写身份文件并执行多轮请求。新包导入没有文件或网络副作用，`build` 不联网，`send` 才发送。

## 匿名身份的创建、恢复与游客状态

本轮继续追到了冷启动入口、状态判定、持久化和失败去向。客户端负责申请和缓存，业务 `userid`、`session` 来自 activate 响应；已检查的这条路径没有本地计算这两个标识的算法。服务端是在创建新用户还是恢复已有用户，以及身份关联/准入规则，不能仅凭客户端代码确定。

```text
账号管理器初始化
  → 从账号 KV 恢复 UserInfo
  → 冷启动 LoginApplication.init$lambda$5
  → AccountManager.getActivateObservable（uq.e0.s）
      ├─ 已正式登录：直接返回
      ├─ 已有 userid 且非 force：复用缓存，直接返回
      ├─ 正在激活或登录：拒绝重复操作
      └─ 需要激活：采集资料、构建参数 → POST /api/sns/v1/user/activate
           ├─ 成功：接收 userid/session，标记 isReal=false，保存账号信息
           └─ 失败/没有 userid：启动流程进入欢迎/登录页分支
```

### 启动与缓存复用

- `com/xingin/xhs/app/LoginApplication.java:187` 的启动 lambda 更新 `open_num`，在需要时调用 `e0.s(..., "cold_start", ...)`，调用链带 `.retry(2L)`。
- `uq/e0.java:1327` 起的激活入口，早退条件是 `isLogin || (!force && isActivate)`。`force` 不能覆盖“已经正式登录”的早退；此条件不能简化为每次启动都向服务器申请新身份。
- `uq/e0.java:2344` 的 `H()`（isActivate）只是 `userid` 非空检查，**不等于 sid 已通过服务端有效性校验**。`O()`（isLogin）另检查登录状态值是否为 1。
- `uq/e0.java:286` 起读取账号 JSON；恢复时 `isReal=true` 且 session 不为空/不等于 `session.` 才把旧登录状态设为 1。未登录的缓存身份可以存在且继续复用。

### 申请前的实际输入

`uq/e0.java:1354` 读取 `open_num`，以 `open_num <= 1` 决定 `install_first_open`。这个值并非每次调用都应固定为 true。

`uq/e0.java:2615` 的 `a(map)` 采集 Android ID、SDK level、OAID/GAID、受条件控制的 MAC/IMEI、归因与安装时间等。安装时间来自 `PackageInfo.firstInstallTime`，格式是 `yyyy-MM-dd k:mm:ss`。这些数据帮助服务端关联设备，但不直接在客户端计算业务 uid。

`last_login_user_id` 优先使用调用方传入值，否则取当前缓存 userid；DID 管理器提供当前 DID、上次 DID、DID 来源。`source` 由 open_url 是否为空决定。`extra_data` 补充 systemFontSize 和 em。

**`after_register` 是本次发现的关键语义：**请求里的值取 `e0.P() → l0()`，即延后登录相关策略；源码表达式是配置 `android_force_login_afterwards_all` 与 `!U()` 的组合，`U()` 还受地区/数据区策略影响（`uq/e0.java:2422`、`:2456`、`:4269`）。不能把名字直译成“用户已经注册过”，也不能按“匿名就应为 false”硬编码。

GLM `/tmp/xiaomi_v3_e2e.py` 将这个参数固定为 false；本轮运行进程的 `IUserService.isLoginDelay()` 为 true。两者表明旧脚本没有复现实际策略，但不是因果对照实验，**不能认定改一个布尔值就能消除 -18001，也不应无条件固定为 true**。配置模板中的布尔值是占位示例，正式调用应填写实际状态。

`client_public_key_base64` 也受策略控制：`fs/d.java:147` 的 `d("activate")` 先检查 `uq.c.g()`，关闭或失败时可返回 null，Retrofit 的 nullable Field 因而可能不发送。当前 Python client 选择生成该字段，是一个明确实现分支，不是所有 App 运行状态必然携带的字段。

### 成功后保存什么

`uq/e0.java:1834` 起先构建账号对象，保存 response.userid / response.session，并标记非正式登录；`:1886` 起同步 `UserInfo.isReal=false`、sessionNum、secureSession、userToken、userid，最后调用 `m0()` 保存。

旧存储路径是按包名取得 KV，键 `key_desc_userinfo` 保存 UserInfo JSON。新账号存储路径由 `wr.c.A() → C()` 写 `login_user_info_kv` 中的 `login_account_info_key`；还存在 `login_user_id_key`、`login_user_session_num_key`、`login_user_is_real_key` 等投影缓存。`q3e.h` 是 MMKV2/SharedPreferences 包装，**不能将这些逻辑键一律解释成同名 XML 文件**。

sid 规范化只补 `session.` 前缀，不生成服务端 session 主体。`mua.u/uniform_id`、gid、shield 的 main_hmac 是另外的存储/网络链，不应与账号 userid/session 混同。

### 激活失败与游客判定

`LoginApplication` 的失败回调发布激活失败事件；`wsd.i` / `wsd.f` 的启动控制器检查有无 userid：激活结束但无用户、或等待事件超时，会进入 `splash_activate_fail` 对应的欢迎/登录页。已检查的路径未见本地生成一个随机 userid/session 后继续使用的后备分支。

`IUserService.isTourist()` 与“已有可用匿名 uid/sid”也不是同一个判定。静态逻辑是延后登录策略成立且未登录，未必要求 userid 非空。因此只看到 isTourist=true 不能宣布匿名身份创建成功。

### 本轮只读运行时证据

[inspect_anonymous_account.js](../artifacts/scripts/inspect_anonymous_account.js) attach 到现有进程，只读取 Java 方法和对象状态；未调用 activate、修改账号字段、清空缓存或重启 App。记录见 [anonymous-account-state.jsonl](../artifacts/emu_out/activate/anonymous-account-state.jsonl)。

- 运行中的 `ILoginService` 反射确认同一个 `/api/sns/v1/user/activate` endpoint 和 23 参数签名。
- `isLogin=false`、`isRealLogin=false`、`isTourist=true`、`isLoginDelay=true`、`isActivateFinish=false`。
- 扫到两个 UserInfo 对象，其中非空 userid 的对象数为 0；这只是本次时刻的堆状态，不是证明所有存储都不存在账号。

该快照不同于之前已经带 sid/uid 的旧请求样本，不能拼接成同一次成功激活。当前结论是客户端创建/恢复流程与策略条件已经定位；“全新设备成功获得匿名 uid/sid”的完整实时请求响应，以及服务器如何生成/选择该 uid，仍未验证。

## 表单字段

来源：`artifacts/jadx_out/sources/com/xingin/account/net/api/ILoginService.java:26`，`uq/e0.java:1550` 至 activate 调用点。按 Retrofit 声明顺序编码：

```text
idfa, idfv, android_id, channel, pasteboard, category, oaid,
android_version, mac, gaid, attribution_id, imei_encrypted, install_time,
install_first_open, open_url, after_register, last_login_user_id, extra_data,
source, did_cur_value, did_last_value, did_cur_source, client_public_key_base64
```

配置要求前 22 个字段显式提供；`install_first_open`、`after_register` 为 JSON bool，其余为未 URL 编码字符串。`extra_data` 是 JSON 文本，设备资料、安装时间、did 来源等由调用方提供。源码中 `source` 随 open_url 是否为空选择 0/1；不要无条件沿用某个历史值。

最后一个字段由独立临时 X25519 密钥对生成。该密钥对与 x-mini 会话分开；一次重试保留同一个表单和公钥，只重建时间、counter、mua 和签名。客户端不伪造 Android 采集字段，也不修改设备上的身份缓存。

## 原生 POST 对拍

[probe_activate_signing.js](../artifacts/scripts/probe_activate_signing.js) 在 App 中创建本地 `Interceptor.Chain`：`proceed()` 返回模拟 HTTP 200，不访问网络。`Native.initialize("main")` 读取已有缓存；测试结束销毁临时 context。hash-update hook 仅在测试调用窗口记录输入。

两组 FormBody 分别包含普通字段，以及中文、空格、加号、斜杠、等号、`~!*()`、空值。观测结果：

```text
message = encoded_path
        + xy-business-params
        + xy-common-params
        + xy-direction             # 存在才拼入
        + xy-live-net-bandwidth
        + xy-live-net-networktype
        + xy-platform-info
        + xy-scene
        + exact_encoded_form_body
```

两个输入消息长度分别为 837、940 字节。Python 表单字节、message 字节、完整 shield 均与 native 一致。样本见 [activate-native.json](../algorithm/tests/fixtures/activate-native.json)，原始记录见 [native-signing.jsonl](../artifacts/emu_out/activate/native-signing.jsonl)。此测试证明 FormBody 签名规则，不证明测试字段能通过服务器业务校验，也不扩展到 multipart/任意 RequestBody。

测试窗口中 App 的 ContextHolder deviceId 与旧 profile 的 deviceId 已不同；native 的 platform header 和 shield 外层使用 ContextHolder 的值。向量保留这一真实观测，没有把混合 profile 当作可联网身份。正式客户端使用一份配置统一生成身份字段。

## 使用

复制 [配置模板](../algorithm/activate/config.example.json)，用同一设备的真实资料替换占位值。`common` 为未编码公共参数，`unsigned_headers` 仅允许业务、direction、scene、NQE 等显式上下文头；mua/signature/platform 等由客户端生成。`uniform_id`、gid、telemetry、s.xml 必须来自配套设备状态。

```sh
python3 -m algorithm activate build \
  --config /absolute/path/activate-config.json \
  --telemetry /absolute/path/telemetry.json \
  --prefs /absolute/path/s.xml \
  --out /absolute/path/activate-build
```

将 `build` 改为 `send` 才联网。每次使用新的输出目录，`--time-offset-ms` 是服务器时间减当前 Python 主机时间，不能直接搬手机时差。

```python
from algorithm.activate import ActivateClient

client = ActivateClient(config, "/absolute/path/s.xml")
request = client.build(telemetry)  # 离线构造
# result = client.fetch(telemetry)  # 显式发送，最多两次
```

输出包括每次尝试的 request JSON、精确 body 字节、响应字节及 result。exchange 私钥保存为权限 0600 的 `account-exchange-private.key`，已有同名文件时拒绝覆盖。HTTP 406 的 `xy-ter-str` 原样另存为 `challenge-N.xml`，不覆盖输入 s.xml。

- 只有 HTTP 200、`success=true`、整数 `code=0`，且非空 session/userid 齐全时，才报告 `ok=true`。
- session 无 `session.` 前缀时补齐；uid 使用 `userid` 字段，不拿 `mua.u` 代替。
- 406 下发可解包 mode 4 时最多重试一次；mode 1、非法记录、第二次 406 都明确失败，保留证据。
- `-18001` 等业务失败不会循环注册或继续调用 homefeed；CLI 返回非零。

## 验证

```sh
.venv/bin/python -m unittest algorithm.tests.test_activate -v
```

覆盖原生双向量、全部签名使用相同表单、sid 规范化及失败识别、mode-1 原样保留、mode-4 有界重试、无效 challenge、gzip/cookie/实际发送字节、CLI 离线与私钥权限、设备关联检查及 counter 溢出。
