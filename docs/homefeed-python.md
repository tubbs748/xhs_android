# homefeed 纯 Python 请求流程

入口：[algorithm/homefeed](../algorithm/homefeed/)。目录职责、统一 CLI 和导入迁移见 [algorithm/README.md](../algorithm/README.md)。仅依赖 Python 标准库和 `algorithm` 内已有算法，不导入 harness，不需要 ADB、Frida、IDA 或 App 进程。

当前验证：**新建 X25519 会话、重新编码 mua、生成全部签名并用 Python HTTPS 发送，返回 HTTP 200、code=0、success=true、8 条推荐数据。** 这次没有复用捕获的 mua、sig、s1 或 shield，也没有继续 App 内存中的会话密钥。

## 调用

在项目根目录执行：

```sh
python3 -m algorithm homefeed send \
  --profile artifacts/emu_out/homefeed_python/inputs/profile.json \
  --telemetry artifacts/emu_out/homefeed_python/inputs/telemetry.json \
  --prefs artifacts/emu_out/homefeed_python/inputs/s.xml \
  --out artifacts/emu_out/homefeed_python/run
```

把 `send` 换成 `build` 只生成请求文件，不联网。输出包含 `request.json`；发送后另外保存解压后的 `response.bin` 与 `result.json`。只有 HTTP 200、业务成功且返回非空推荐列表时，CLI 才退出 0。

调用接口：

```python
import json
from pathlib import Path
from algorithm.homefeed import HomefeedClient

root = Path("artifacts/emu_out/homefeed_python/inputs")
client = HomefeedClient(json.loads((root / "profile.json").read_text()),
                        root / "s.xml", time_offset_ms=0)
result = client.fetch((root / "telemetry.json").read_bytes())
print(result["status"], result["note_count"])
```

同一 client 多次调用会复用其新建会话和 CookieJar，每次消费一个 counter。不同 client 创建不同的 X25519 会话。初始 counter 默认 2，对应已观察到的冷启动 homefeed 形态；不是要求服务端必须从 2 开始的推断。该 client 不支持多线程并发调用。

## 输入与初始化边界

这里完成的是**已有注册设备身份的 homefeed 客户端初始化**。三类输入明确分开：

| 输入 | 用途与来源 |
|---|---|
| `profile.json` | 设备/应用配置、缓存的 gid/uniform_id、真实 known_signal 和网络测量值；不包含 mua 或签名 |
| `telemetry.json` | 未压缩设备采集 JSON；本次使用已导出的 96 字段明文，按原始字节编码 |
| `s.xml` | 同一设备 SharedPreferences，读取并解包 main_hmac 得到 shield key |

profile 顶层固定为：

```text
common       未 URL 编码的公共参数键值，包括 deviceId/did/sid/fid/gid/build/app_id 等
uniform_id   服务端/缓存提供的值
user_agent   当前设备与 App 的 UA 配置
known_signal 设备信号对象；session_id 与 req_interval_info 由 client 维护
network      {"bandwidth": "测量字符串", "type": "网络分类字符串"}
```

具体输入样本与来源说明保存在 [inputs](../artifacts/emu_out/homefeed_python/inputs/)。profile 中不保留旧 `t`、`launch_id`、签名头、完整请求 URL 或会话私钥。`common` 中的全部值使用未编码字符串，client 统一编码；不要将 `Asia%2FShanghai` 等已经编码的值再传入。

gid/uniform_id 是服务端下发数据，不能本地凭空计算。当前实现从已有缓存配置读取，**不包含空设备的首次注册与全部 Android 采集器实现**；注册编码算法另见 [xmini/gid.py](../algorithm/xmini/gid.py)。采集 JSON 中尚未还原的硬件/应用证明字段，例如 x303，仍作为外部观测值保留，没有随机伪造或平移其内部时间。本次 200 证明这组输入可用，不代表这些证明字段的生成算法也已闭合。更新设备/缓存后应同时更新配套采集输入，`telemetry.x146` 与 common.gid 不一致会直接报错。

## 匿名访问的 sid、uid 来源

未手动登录的 App 仍可拥有激活后的业务身份。当前成功请求的 `common.sid` 非空、`uis=light`；不能把“未登录”直接等同于 `sid=""`。当前 Python client 从配置读取该 sid，没有实现首次 activate。

本地 Java 静态调用链如下：

```text
POST /api/sns/v1/user/activate
  → ActivateResponse.session → UserInfo.setSessionNum(...)
  → ActivateResponse.userid  → UserInfo.setUserid(...)
  → UserInfo.setReal(false)
  → 保存用户信息
  → IUserService.getSessionId() / getUserId()
  → 公共请求参数与业务使用
```

可复核锚点：

- `artifacts/jadx_out/sources/com/xingin/account/net/api/ILoginService.java:26` 声明 activate POST。
- `com/xingin/account/entity/ActivateResponseJsonAdapter.java:294` / `:302` 将字段明确映射为 `session` / `userid`。
- `uq/e0.java:1887` 至 `:1910` 设置非正式登录标记、session、userid，`:1980` 调用保存入口。
- `uq/e0.java:4310` 的 `n0()` 包含旧存储分支：按包名取得 KV，写入 `key_desc_userinfo`；另一账号存储分支交给 `wr.c.F(...)`。这里仅确认静态存储分支，未认定当前进程使用其中哪一种。
- `com/xingin/account/entities/UserInfo.java:5790` 的 `getSessionId()`：空值或仅 `session.` 返回空；已有前缀则保留，否则补 `session.`。因此 sid 数字主体来自服务端，前缀可以由客户端补齐。
- `kcd/b.java:158` 将 sid 委托给 `IUserService.getSessionId()`；`mud/e.java` 将该供给函数绑定到公共参数 `sid`。

需要区分三类标识：

| 标识 | 来源 | 含义 |
|---|---|---|
| 业务 sid | activate 响应 `session`，客户端规范化前缀 | 激活/用户会话，可能在手动登录前存在 |
| 业务 uid / userid | activate 响应 `userid` | 业务用户身份；当前上传 `e.uid` 的完整 Java 回调连接仍需另行确认 |
| `mua.u` / uniform_id | `as.xiaohongshu.com/api/v1/profile/android` 响应 `data.u`，libtiny 缓存键 `uniform_id` | 另一条设备识别链，不能替代业务 uid |

`known_signal.session_id` 则是请求场景使用的会话标识；当前 Python client 本地创建 UUID 加 `-000`，不能替代服务端 sid。

证据边界：activate 的来源和赋值由本地 JADX 静态代码确认；现有请求证明未手动登录的设备已携带 sid，但当前 sid/uid 首次下发的原始 activate 响应尚未捕获。此前 libxyass 研究已发现 Java 构建混用风险，不能将这一静态链表述成对当前进程首次激活的动态实测。uniform_id 的 native 来源见 [mua 分层分析](x-mini-mua-layers.md#u：profile-下发与-uniform_id-缓存)。

匿名身份的冷启动条件、缓存复用、`after_register` 策略及运行时状态，见 [activate 详细流程](user-activate.md#匿名身份的创建恢复与游客状态)。`isTourist=true` 本身并不证明已经取得可用 uid/sid。

## 计算顺序

```text
profile + s.xml
    → 检查构建和身份 → 解包 main_hmac → 64B shield key
    → Session.create(): 新随机数、X25519 密钥对与共享密钥
    → 建立 client session_id、launch_id、counter、CookieJar

设备采集 JSON + 当前业务状态
    → query 参数、trace_id、known_signal、common t
    → Session.encode: metadata + zlib + AES-CBC → 新 mua
    → method/path/raw_query/body hash/mua → x-mini-sig
    → 同一消息 + LE32 counter → x-mini-s1
    → path/query + 七个头的值 → mode-4 HMAC + 封装 → shield
    → HTTPS GET → Cookie 回写 → gzip 解压 → HTTP/业务结果检查
```

query 通过结构化字段生成，保留空值，使用 `%20` 编码空格；common 使用表单风格编码。签名使用最终 raw query，发送时不再重排或二次编码。冷启动广告/游标状态使用空值，分页或其他明确业务状态可通过 `build(..., query={...})` / `fetch(..., query={...})` 的字符串参数覆盖。这里不实现自动翻页或批量抓取。

shield 输入现在集中在 [shield.get_request_message](../algorithm/shield/envelope.py)，旧 harness 也复用这一函数：

```text
path + raw_query
+ xy-business-params
+ xy-common-params
+ xy-direction
+ xy-live-net-bandwidth
+ xy-live-net-networktype
+ xy-platform-info
+ xy-scene
```

`xy-direction=14` 必须独立加入，不能误并进带宽常量；`xy-platform-info` 在摘要计算前生成。请求最终同时携带这些头及 shield。

## 时间域

`time_offset_ms` 表示服务端时间相对**执行 Python 的本机时钟**的修正值。本次 Mac 时钟已与服务端接近，因此使用默认 `0`：

- s1 秒：`wall_ms // 1000`
- common.t：`(wall_ms + time_offset_ms) // 1000`
- shield：分别写入 `wall_ms` 和 `time_offset_ms`

不能把手机的约 914 秒偏移直接加到 Mac 时间上。`--timestamp-ms` 用于明确给出时间、进行离线复算；正常发送默认读本机时间。

## 验证证据

实际结果保存在 [fresh_session](../artifacts/emu_out/homefeed_python/fresh_session/)，独立复核报告为 [verification.json](../artifacts/emu_out/homefeed_python/fresh_session/verification.json)：

| 检查 | 结果 |
|---|---|
| 新会话公钥与旧 App 捕获不同 | 是 |
| 新会话 random_s 与旧捕获不同 | 是 |
| mua、sig、s1、shield 均与旧捕获不同 | 是 |
| query 重新生成 | 是 |
| mua.c / s1.c | 2 / 2 |
| 完整 sig/s1 本地复算 | 一致 |
| s.xml → shield 再计算 | 一致 |
| HTTP / 业务结果 | 200 / code=0 / success=true |
| 推荐条数 | 8 |

回归命令：

```sh
python3 -m unittest discover -s algorithm/tests -t .
PYTHONPATH=artifacts/harness python3 -m unittest test_api_probe
```

重构后共 40 项测试（31 项独立算法测试、9 项 harness 集成测试），覆盖完整请求与重构前逐字节一致，并包括新会话和 counter 生命周期、mua 原始明文解密回验、方向字段原生黄金样本、query 编码、时间域、错误身份绑定、Cookie 实际回传、gzip 响应及 406 不误判成功。
