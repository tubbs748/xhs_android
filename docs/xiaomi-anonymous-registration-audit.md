# Xiaomi 匿名注册脚本审计

2026-11-27 检查 `/tmp`（macOS 实际路径 `/private/tmp`）中的 9 份 `xiaomi*.py`，并离线核对保存的请求、响应、challenge 与 XML。未导入或执行这些联网脚本，未修改其原文件，未发起新注册请求。

**结论：部分早期实现确实错误，后期请求的三项签名计算可以重现，但整个匿名初始化流程尚未与 native 等价。现有失败记录不能证明“构造已完全正确，只剩 IP/服务端策略”。** 特别是 `native_mirror` 并没有复现原生无缓存行为。

审计工具：[audit_xiaomi_registration.py](../artifacts/scripts/audit_xiaomi_registration.py)。报告：[report.json](../artifacts/emu_out/activate/xiaomi-audit/report.json)，含输入文件大小、SHA-256、响应分类与逐请求检查。报告不输出完整身份、密钥和认证头。

```sh
PYTHONPATH=. .venv/bin/python artifacts/scripts/audit_xiaomi_registration.py
```

## 脚本之间的区别

| 脚本 | 实际行为与主要问题 |
|---|---|
| `xiaomi_e2e.py` | 本地拼出随机 `session.*`，迁移旧 Pixel key，再构造 homefeed 输入；没有完成服务端匿名身份签发。每次重建身份，却可能复用旧 gid/uniform_id |
| `xiaomi_activate.py` | 尝试多种 POST 摘要拼接；早期 platform deviceId 与 UUID 不一致，完整 x-mini 头不齐；读取与修改文件、请求循环发生在模块顶层 |
| `xiaomi_full_e2e.py` | 新身份与已存在 gid/profile 等文件可能混用，platform header 仍使用 did32；gzip 判断错误 |
| `xiaomi_v2_e2e.py` / `xiaomi_v3_e2e.py` | 修正了一部分字段，但把 mode-1 下发记录重建为 mode 4；仍混用构造的设备字段与旧采集模板 |
| `xiaomi_anon_search.py` | 主流程测试空 sid 的搜索，不是完成 activate 的注册脚本；返回 -100 不能证明匿名账号初始化成功或失败的具体原因 |
| `xiaomi_anon2.py` | 部分跨载荷字段更一致，但随机替代尚未还原的 x185/x302/x303；引导阶段仍重建 mode-4 XML |
| `xiaomi_anon2_native_mirror.py` | 删除 shield 模拟无缓存、改写 mode 1、重建 Client；因此不是原生调用的等价对照 |
| `xiaomi_anon2_variants.py` | A 改 after_register；B 还删除 x302/x303。检查时未找到 A/B 结果文件，不能把脚本存在当成实验完成 |

## 无缓存请求并不省略 shield

`xiaomi_anon2_native_mirror.py:94–99` 先用有效 XML 建立 `ActivateClient`，再从生成请求中删除 `shield`。它的注释声称这与 native 无 key 请求逐字节相同，已被原始 native 实验否定。

真实观测是：`main_hmac` 缺失 → context 的 key 对象为空 → 仍发送 `XY…` shield，mode=0、摘要为 16 字节零。收到有效 mode-4 challenge 后，native 装载 key 并在同次 `intercept` 中重试相同 URL。详见 [shield-initialization.md](shield-initialization.md#空缓存初始化与是否存在专门接口)。

删除 header 和发送 mode-0 header 是两个不同的实验输入。它们都获得 406，也不能证明服务端后续状态完全一致。

## mode 1 被擅自改为 mode 4

这是本次能直接从保存文件复核的问题，不只是代码中潜在的分支：

| 目录 | 保存的原始 challenge | 当前 s.xml | key 的 64 字节 |
|---|---|---|---|
| `xiaomi_v2` | mode 1，80B 记录 | mode 4，80B 记录 | 相同 |
| `xiaomi_v3` | mode 1，80B 记录 | mode 4，80B 记录 | 相同 |
| `xiaomi_anon2` | mode 1，80B 记录 | mode 4，81B 记录 | 相同 |

`native_mirror.py:119` 虽然先原样保存，`:125–135` 随后又覆盖成新加密的 mode-4 记录。`:122–124` 把 mode 1 解释为“同 key 重确认”没有 native 分支证据。

相同的 key 内容不证明两种模式的算法、封装或状态语义相同；shield 外层本身也携带 mode。现有 `algorithm/shield` 明确只实现 mode 4，不能靠修改存储模式绕过这一实现边界。**应保留原始 challenge，并继续确认原生 mode-1 消费逻辑；当前材料不足以宣布这一问题已排除。**

## 后期签名字节计算已离线核对

以下四份结果保存了完整请求及 generation 时间、counter：

- `xiaomi_anon/activate-m3-result.json`
- `xiaomi_anon/activate-stats-result.json`
- `xiaomi_anon2/activate-v2-result.json`
- `xiaomi_anon2/activate-native-mirror-result.json` 中的重试请求

对保存的原始 form body、path、headers 和 mua 重新计算，四份全部满足：

- Content-Length、OkHttp FormBody 编码一致。
- `x-mini-sig`、`x-mini-s1` 与现有算法实现逐字节一致。
- 使用当前目录保存的 key、原时间与偏移重算 mode-4 shield，与请求记录逐字节一致。
- deviceId、did、gid 的已检查头/表单位置一致；mua 明文元数据 counter 与生成记录一致。

这说明这四个样本没有发现普通拼接或签名计算错误，**不证明服务器接受了其协议模式或采集数据**。本次没有解密这些历史 mua 的密文证明它与旁边的 telemetry 文件完全相同，也没有历史私钥可据此复原整个会话。mode-4 自洽检查尤其不能证明 mode-1 challenge 应当用 mode 4 回答。

## 采集字段仍是未经验证的替代值

`xiaomi_anon2.py:135–150` 的 `fresh_attestation()` 用本地新建 P-256 私钥对随机 32 字节签名，把结果作为 x303，并随机生成 x185/x302。脚本自己也注明原始生成器没有还原。

DER 格式正确只证明编码形状，不证明签名消息、密钥来源、服务端认可的公钥、设备或应用绑定关系正确。当前不能认定 x303 一定是某种硬件证明，也不能认定它就是 -18001 的原因。更不能把“随机造一个格式相同的值”当作已排除采集层。

保留的 v2/v3/anon 数据中，register 与 telemetry 的 x231/x232 总容量及 x236/x237 可用容量不一致；anon2 在这些字段上已经一致。可用容量允许随时间变化，总容量差异和模板来源仍需结合采集时刻解释。`FORBIDDEN` 检查只检查列出的字面值，不能证明其他设备关联或内部关系全部正确。

另外，anon2 每次运行都先生成新的 token/签名和随机容量，再根据不同文件是否存在分别决定是否生成 profile、telemetry。这种恢复方式在文件部分缺失时可混合不同批次的数据；应将“潜在续跑缺陷”和“本次保存样本确实不一致”分开，不能一概推定已经触发。

## 策略字段及实验设计

后期四份完整请求的 `after_register` 均为 false。静态代码已确认它来自延后登录/地区配置，不能按“匿名用户”直接推导 false。现有运行时曾观测 isLoginDelay=true，但不是同身份、同请求的因果对照，仍不能保证改 true 就成功。

`xiaomi_anon2_variants.py` 有对应 A/B 代码，但本次审计时没有 `activate-A-result.json` 或 `activate-B-result.json`。B 同时改变 after_register 并删除两个字段，若直接与原始基线比较，也不是单变量实验。

`native_mirror.py:137` 另建 `ActivateClient`，因而重试时 account exchange 公钥、表单和 x-mini 会话也重新生成。其首个请求没有保存到 trace，只有响应；无法对两次请求做完整字节差异核对。它不能用于证明“只改变了 shield 来源”。

## 响应究竟证明了什么

后期 v2/v3/anon2 的 activate 响应为 HTTP 200、业务 `code=-18001`、`success=false`，没有 session/userid，并给出 `after_register=false`、`show_skip=false`、`user_exists=false` 等策略字段。只能确认本次没有签发可用匿名身份，不能据此定位到 IP、设备证明或某一个参数。

早期 `xiaomi_dev/activate-response-full-body.json` 明确有 `code=300014` 的设备异常消息，配套 meta 有 `Verifytype=290`；这属于独立样本，不能把它与后期 -18001 合并解释成同一个原因。另有 `code=0/success=true/data={}` 的响应，仍未签发身份；`native_mirror` 首次响应虽然业务 code=0，但 HTTP 为 406，同样不是激活成功。

成功标准仍是 HTTP 200、业务成功、非空 session 和 userid 同时齐全。register 得到 gid、profile 得到 uniform_id、前置上报 HTTP 200，都不能替代这个标准。

## 后续分析的可靠起点

目前应保留“mode-4 算术已对拍”和“当前匿名注册仍失败”两条独立结论，撤回“原生镜像成功复现”“采集关联完全排除”“只剩环境限制”等判断。下一处明确的实现缺口是原生 mode-1 challenge 的消费行为；采集字段与延后登录策略仍需配套原生记录确认。继续叠加随机字段或反复重跑这批脚本，不能得到可解释的根因证据。

另有两个与最终业务根因无关、但会妨碍调试的代码缺陷：早期脚本使用 `data[:1] == b"\x1f\x8b"`，一字节不可能等于两字节，gzip 分支永远不执行；多处对 `json.dumps(...)` 结果直接 `[:100000]` 截断，大响应会留下非法 JSON。此次已解析的后期四份请求报告没有发生 JSON 截断。
