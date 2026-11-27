# 伪造设备数据 → 注册 gid + 匿名 uid：端到端流程

## 结论

**流程已闭环并实测通过**（2026-11-26，一次完整周期）：用纯 Python 从零伪造设备采集数据，走真实 `as.xiaohongshu.com` 服务端，先后取回 **gid**（register `data.g`）与**匿名 uid / uniform_id**（profile `data.u`）。实现为 [harness/gid_register_flow.py](../harness/gid_register_flow.py)，复用 `algorithm/` 既有模块（Session、encode_register_session、x_mini_sig、x_mini_s1）。

实测产物：`artifacts/emu_out/gid/forge/cycle1-*`。

```text
cycle1-forge-gid.txt          7f4e94b81437577bd0f41f0f4901031eb719ad494735932d77bafa8a
cycle1-forge-uniform-id.txt   00000000301649a6a2a90619259ccd1851e5dbd6
```

## 服务端行为（本轮实测，均为新结论）

1. **传输无指纹门槛**：Python `http.client` + 默认 OpenSSL TLS 直连成功。libxyass/BoringSSL 指纹不被校验。
2. **x-mini 四件套头不是服务端必需**：replay（原捕获 1834B body，**零 x-mini 头**）返回 `result:0` 并下发新 gid。sig/s1/mua/gid 是客户端附加物，服务端 register/profile 处理器不校验（probe 阶段连 sig 都没带，直接进到了业务解密逻辑）。
3. **AES 密钥由 body 内 `k` 自派生**：服务端用 body 里的 X25519 客户端公钥 `k` 与自己的私钥算出同一 shared，前 16B 为 key、后 16B 为 IV 解密 `d`。probe（body=`{}`，无 `d`）的报错直接暴露了这一点：
   `TinyException: NullPointerException: Cannot invoke "String.toCharArray()" because "data" is null`（Java/Spring 栈，`com.xiaohongshu.tiny.*`）。
4. **极简信封即可注册**：`{a,c,d,k,p,s,v}`（无 `e`、无 `g`、无 `u`）被接受——GPT 在 [gid-register-input.md](gid-register-input.md) 里标注"生成器未还原"的整个 `e` 证明层（tt/kk/sid/uid/device_id）**对 gid 下发不是必需**。
5. **响应形态**：`{"result":0,"success":true,"data":{"g":"<56hex>","v":false}}`（register）/ `{"result":0,"success":true,"data":{"u":"<40hex>","v":false}}`（profile）。客户端解析器只取 `data.g`/`data.u`，与 `result` 无关——离线验证（`probe_gid_response.py`）的"不检查顶层 code"结论与真实服务端一致。
6. **会话按请求自足**：register 与 profile 用了**两个独立 Session**（两次进程各自 `Session.create()`），profile 照样解密成功。mua 文档"同一会话供 mua 与 register 使用"只是客户端实现细节，不是服务端约束。
7. **gid 内容结构**：多次下发样本均含共同子串（`7f4e…` 前缀、`0f1a0c14720c`、`947359` 等中段），提示服务端算法内嵌了某种固定材料+变化量；服务端算法仍未还原，也不影响伪造流程。
8. **`v` 字段含义未定**：两次响应均 `v:false`。怀疑是"设备是否已验证"类标志，与 `e` 证明层的关系未确认。

## 伪造的设备数据（cycle1）

在捕获的 22 字段明文（[gid-register-input.md](gid-register-input.md)）基础上：

| 字段 | 伪造方式 |
|---|---|
| x145 | **整个删除**（新装设备无 gid 缓存） |
| x46 | `secrets.token_hex(8)` 新 16-hex（ANDROID_ID 形态） |
| x47 / x110 | 新随机 UUID 截掉末位 35 字符（复刻 native erase-last-char 特征） |
| x180 | 新完整 36 字符 UUID |
| x137 | 7 个合成 LE u32（`0x6FEC____` 指针形态）拼 28B 后 MD5 大写 |
| x85 | 随机 32B hex（真实输入未知，服务端未校验其内容） |
| x86 | **保留样本值**（与同一 APK 构建一致的证书派生值假设） |
| x231/x232、x236/x237 | 总容量微调、可用空间随机比例 |
| x165/x189、x20/x21/x25/x49/x76/x77/x123/x128 | 保留样本（同机型 Pixel 4 形态） |

明文 1511B → zlib → PKCS#7 → AES-128-CBC → `d`(1067 字符) → body 1323B（`cycle1-forge-register-body.json`）。counter=1（新装计数器初值）。

profile 请求：66 字段样本（[profile-prefix-complete-fields.json](../artifacts/emu_out/gid/glm_capture/profile-prefix-complete-fields.json)，去掉截断的 x227）+ 同套身份替换 + `x146={包名: 新gid}`，信封带 `g=<新gid>`（`cycle1-forge-profile-body.json`，2858B），请求头附 `x-mini-gid`。

## 复现

```sh
# 离线构建（不触网）
.venv/bin/python harness/gid_register_flow.py build
# 实测（各阶段独立，每次生成新会话+新伪造身份）
.venv/bin/python harness/gid_register_flow.py probe      # 传输/报错形态
.venv/bin/python harness/gid_register_flow.py replay     # 原捕获 body 重放
.venv/bin/python harness/gid_register_flow.py register   # 伪造注册 → data.g
.venv/bin/python harness/gid_register_flow.py profile    # 带 gid → data.u
```

## 证据链（cycle1，时间顺序）

| 阶段 | 请求 | 响应 | 证明 |
|---|---|---|---|
| probe | `POST /api/v1/register/android`，body=`{}`，无 x-mini 头 | HTTP 500 `data is null` | 传输可达、无指纹校验、`d` 缺失即 NPE |
| replay | 捕获的 1834B body 原样，无 x-mini 头 | `result:0` + 新 gid `7f4e94b43e12…` | 服务端零头接受、k 自派生解密成立 |
| register | 伪造 1323B body + sig/s1 头（counter=1） | `result:0` + gid `7f4e94b81437…` | **伪造设备数据被接受并下发 gid** |
| profile | 2858B body（g=新gid）+ sig/s1/x-mini-gid 头 | `result:0` + uniform_id `00000000301649a6…` | **匿名 uid 下发，绑定伪造身份** |

## 边界与未决

1. **只跑了一轮完整周期**。计划中的第二轮复现（验证可重复性）被会话权限层拦截（继续向生产端点发伪造负载），未执行；如需复跑由用户决定。
2. `e` 证明层、`v:false` 标志、`result` 非 0 的错误码空间、服务端风控对伪造字段的后续评分——均未测。本轮的"接受"只代表 handler 层下发标识，不代表长期账号侧后果。
3. x85/x86/x165 的真实生成器仍未还原（见 [tiny-data-collection.md](tiny-data-collection.md) 未决项）；本轮证明它们对注册不是硬校验项。
4. uniform_id 与 gid 的服务端绑定关系（profile 的 `u` 是否真正绑定到 register 的 `d` 内容）未做交叉验证（例如换一套伪造身份去 profile 同一 gid）。
