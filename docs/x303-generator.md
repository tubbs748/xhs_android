# x303 生成器全链闭环(mua tt 字段 = register e.tt)

2026-12-02。结论先行:**x303 = e.tt = 同一缓存 0x8D3E10 的同一字符串,同会话必然相等**。生成链:hex(X25519 持久公钥 @0x8D68F0) → Java `t.b(0x6BC2503A, [alias, hex])` → `e4.a(alias, message)` = AndroidKeyStore EC P-256 `SHA256withECDSA` 签名(message=UTF-8 字节) → Base64 NO_WRAP。**签名消息 = register body "k" 字段逐字节一致**(服务端可验证的绑定)。上承 [register-payload-construction.md](register-payload-construction.md) §3、[x-mini-mua-layers.md](x-mini-mua-layers.md)。

## 1. 链路

```text
[init] 0x155284 静态初始化: 解密串缓存(qword_8D34xx/8D35xx)+互斥锁 0x8D3D68+清零 e_kk(0x8D3DF8)/e_tt(0x8D3E10)
[X25519] 持久公钥 32B → .bss 0x8D68F0 (**keygen 写者已定位 2026-12-02,见 §6 残项表**;前邻 0x8D68D0 = 32B 工作区 = X25519(priv, P2) 第二推导,P2 运行时解析常量静态未读)
[publisher] sub_352F08 (CFF, vtable 任务 0x8570E8 槽6):
  0x3540A0  ADRL X0, unk_8D68F0; MOV W1,#0x20; BL sub_50C2E4   → hex(公钥) 64 字符小写
  0x3540D4  vtable+0x538 NewStringUTF(jstring(hex))
  0x3540F0  BL sub_5B1798(env, args, jstring)                   → Java t.b(0x6BC2503A,[alias,hex])
            = NewObjectArray(2)+SetObjectArrayElement×2+CallStaticObjectMethodV
  返回 jstring → 栈串 → 0x353A14 sub_151C48 → e_tt(0x8D3E10);0x353A2C → e_kk(0x8D3DF8,独立栈串)
  0x150F64   解锁+pthread_cond_broadcast(锁 0x8D3D68,打包器是等待者)
[Java] t.java case 1807896634(=0x6BC2503A) → e4.a((String)objArr[0], (String)objArr[1]):
  KeyStore.getKey(alias, null) ← AndroidKeyStore
  Signature.getInstance("SHA256withECDSA", provider); initSign; update(message.getBytes(UTF_8)); sign()
  → Base64 NO_WRAP(e4.java: 返回 b0.a(sign, 2))
[消费] register 打包器 sub_1C03CC: 0x1C5C14 ADRL qword_8D3E10→e.tt; 0x1C719C e_kk→e.kk
       mua 装配器   sub_1DF15C: 0x1FE968 ADRL qword_8D3E10→x303; 0x1F50DC e_kk→x302
[信封] wasm envelope body "k" = hex(0x8D68F0) 同值(trace 48729 写 'k':'')
```

## 2. 同会话 x303 ≡ e.tt 定案(0x893E10 疑云澄清)

trace 行 311036(PC 0x1FE968/0x1FE96C):`ADRP X1 → 0x79bb2d5000; ADD X1,X1,#0xE10 → 0x79bb2d5e10`。

载入偏移修正:两个锚点统一给出 **bias = 0x79BAA02000**(0x79bb2d8000−0x8D6000 = 0x79bb2d5000−0x8D3000,两式一致)。此前会话算出 bias 0x79BAA42000/0x79BA452000 并推得"0x893E10 第二缓存"是**减法错误**——IDA 注解(ADRL qword_8D3E10)一直正确。原始字节验证:`a1 36 00 b0`(ADRP imm=0x6D5000, 目标页 0x8D3000)+`21 40 38 91`(ADD #0xE10)。

⇒ mua 装配器与 register 打包器读**同一个 std::string 缓存**;LDP size 0x60=96 字符与 x303/e.tt 样本长度一致。跨会话样本不等只是 ECDSA 随机化(nonce)所致,不是两套值。

## 3. trace 证据(qbdi 20261126_104131, 0x186b28 W2=0x5E47912, 11.6M 行)

| 行号 | 证据 |
|---|---|
| 43306-43312 | ADRP X0→0x79bb2d8000; ADD #0x8F0 → 0x79bb2d88f0(=0x8D68F0); MOV W1,#0x20; BL sub_50C2E4 |
| 43453-44xxx | hex 循环(ldrb w24 ×73 行/字节): 22 24 71 1a 52 d3 b9 47… 32B → 64 字符 @0x7a8f812570 |
| 48729 | strb 0x6b('k')+0x22('"')+0x3a(':') — envelope "k" 字段名写入 |
| 48400-48600 | 信封 JSON {"a":"ECFAAF01","c":…} memcpy |
| 311036-311045 | mua 读 0x79bb2d5e10(=0x8D3E10): [X1]=0x71 SSO, size 0x60=96, data 0x7adf437550 |
| 全窗 | **无任何 str/strb 写 0x79bb2d88f0(公钥)与 e_tt/e_kk 缓存** → 三者均在窗前已生成(持久/惰性) |

## 4. Java 侧(jadx)

| 类 | 角色 |
|---|---|
| `com.xingin.tiny.internal.e4` | 签名器:`a(alias, message)`=getKey+SHA256withECDSA+Base64 NO_WRAP;`c()` 软件 KeyStore 兜底(重试上限 3) |
| `com.xingin.tiny.internal.a0` | AndroidKeyStore keygen+attestation(ECGenParameterSpec, setAttestationChallenge, 证书链→k3.b 加密→Base64);唯一 Java 触发点=WalifyReactJSBridgeModule.launchBioAuth(RN walify 桥) |
| `daemon/v.java` | tiny 守护进程自带反射注册表(~167 类,含 KeyPairGenerator/ECGenParameterSpec/KeyGenParameterSpec)→ headless keygen 能力 |
| q7/r7/d4/e7 | 解密串包装/注解反射包装(算法名、provider 名均为运行时解密串) |

## 5. -18001 相关性(请求侧,2026-12-02 更新:登记通道已排查完毕)

1. activate 请求**带 mua 头**→x303 会随 activate 到达服务端;24 表单字段不含 x303/x302/x185。
2. register **完全忽略 mua 头**(零头重放成功已证)→x303 只能经服务端跨请求状态起作用。
3. **ECDSA 公钥登记通道:全部候选已排除**(本轮逐项验证):
   - register body "d":明文 22 字段已解(glm_capture/register-plaintext.json),无 64B EC 点形状字段(x85 仅 32B);
   - activate `client_public_key_base64`:真机样本 URL 解码 44 字符带 padding=**32B X25519**(tiny_r19.log cold_start_config query 同值形态),非 P-256;
   - dvf/vat+vav payload:builder sub_2A3E6C = {AES-128-CBC(workarea[0:16], key=0x8D68D0, iv=0x8D68E0), **裸 32B X25519 公钥 0x8D68F0**},BE-TLV 帧(sub_2A4240),双模板 tag 0/1(MT19937 管理器 0x2E17AC 注册,vtable off_856CA0/856C70)——**只有 X25519,无 ECDSA**;
   - a0 证书链(唯一含 ECDSA 公钥的出口)=RN walify launchBioAuth 用户交互触发,不在匿名注册路径。
4. ⇒ **服务端在匿名链路上没有 x303 的验签公钥**→x303 不可能被 ECDSA 验签,至多形态/状态检查。伪造请求用随机但良构的 DER 签名即可。
5. **新候选(比验签更硬)**:真机语义 = e.tt/e.kk 写入缓存后**同会话所有请求读同一值**(register e 块与 mua 同缓存已证)。我们的伪造流程**每请求重新随机生成 x303/x302**——同一 deviceId 跨请求值漂移,真机不会出现。修复:**已实现**(§8 恒定化构造,algorithm/identity.py)。x302/e.kk(32 大写 hex)输入**已闭环(2026-12-02)**:= AndroidKeyStore Key Attestation 证书链处理串(alias `sdswncxqwcbt2`,challenge=kk 累加串,getEncoded(DER)→**MD5**→32 大写 hex,标准 RFC1321 全常量实证),见 [register-payload-construction.md](register-payload-construction.md) §3;早期"Java MD5 助手 i.a"猜测证伪(kk 走 native keystore 链,但摘要器本身恰是 native MD5)。
6. 剩余 -18001 候选排序:x302/x303 会话内恒定化(**已实现待实验**) > mode-1 challenge 原生消费 > after_register 语义。

## 8. 恒定化构造(2026-12-02 实现,全离线)

按 §5.5 的真机生命周期语义建成的伪造身份模块;56 项单测全绿,离线冒烟已核验 wire 形状。

**模块**:
- `algorithm/crypto/ecdsa_p256.py` — 纯 Python P-256 ECDSA+SHA256(对齐 Java "SHA256withECDSA";.venv 无 cryptography 包),DER 编解码+verify。
- `algorithm/identity.py` — `Identity`(钉住 x302[32 大写 hex]/x185[16 字母数字]/P-256 私钥/测量字段 profile[PROFILE_FIELDS 十项,样本形状]) + `LaunchKeys`(每次 launch 的 X25519 私钥+public_hex+random_s+x303;`session()` 直接产恒定 k/s 信封会话)。持久化:identity JSON v1 + `<name>.launch.json` v2(私钥/公钥互检)。
- 接线:`algorithm/activate/client.py`(kwargs `exchange_private_key`/`session_private_key`/`session_random_s`——native 用同一 0x8D68F0 现役钥做 activate 交换与信封,launch 级恒定)、`algorithm/cli.py activate --identity/--new-launch`、`artifacts/harness/gid_register_flow.py build/register/profile --identity/--new-launch`。

**字段→结构对照(本轮实证,接线依据)**:register d(22 字段)带全部十项测量字段、**无** x302/x185/x303;profile d(66 字段)只带 x185;96 字段 mua 遥测才带 x302/x185/x303。故恒定化分三级:register=信封 k/s 钉住+测量字段钉住(不注 x302/x303);profile=x110/x185 钉住;activate(mua)=Identity.apply 全量钉住+交换/信封钥钉住。

**生命周期**:同 launch 内 k/s/x303/e.tt/e.kk 恒定(重用 launch 文件);`--new-launch`=模拟 app 重启,k/x303 轮换,x302/x185/P-256/测量字段终身不变。冒烟实证:同 launch 两次 build 字节级同 body;轮换后仅 k/x303 变。

**实验结果(2026-12-02,已获用户授权发送;artifacts/emu_out/gid/forge/experiment-constancy-1/)**:
1. **恒定化假设被证伪**:恒定组与阴性对照(同 k/s/deviceId/表单,仅 x302/x185/x303 每请求重随机)双双 HTTP 200 + code=0,服务端对同一 uid 重复签发 session——**x303/x302 漂移不是 -18001 的原因**,服务端(当前)不校验这三个值本身或其跨请求一致性。模块保留:恒定化仍是真机形状保真(指纹面),不再是拒发根因候选。
2. **-18001 真凶=shield 初始化握手**:mode-0 盾头(mode=0/控制=5/16B 零摘要,docs/shield-initialization.md diff 表)首发 activate → 406+Xy-Ter-Str → 服务端对规范 bootstrap 下发 **mode-4** challenge(v2/v3/anon2 时代全得 mode-1——因为它们删盾头或用畸形盾,audit 指出的"删头≠mode-0 是两种输入"正是分界)→ 装载下发 key 同客户端重试 → 业务层签发。旧脚本的 mode-1"重确认"是畸形 bootstrap 的症状,-18001 在那个坏状态下游产生。
3. 产物:identity+launch、bootstrap request/response/challenge 原文、activate-constancy/control-result(含 ssk+secure_session+after_register:true 策略值+游客限额配置)。驱动 artifacts/harness/activate_constancy_experiment.py(--skip-through 可分阶段续跑)。
4. **新 sid 业务面验证(2026-12-02,用户授权,harness/validate_new_sid.py,产物 experiment-constancy-1/sid-validation*/)**:签发 ~25 分钟后,同一 deviceId 四次 GET——sid A(homefeed/search)双双 `code=-100 登录已过期`;sid B homefeed **HTTP 461 `code=300011 账号异常`+`Verifytype: 290`** 风控验证墙(Verifyuuid 内同文案),search 仍 -100。activate 响应策略面明确该账号有正常游客权限(`promote_login.search_login_config.guest_note_limit=12` 等),故 -100/300011 是会话/风控层判定。已确认的服务端行为:**重复 activate 对同 uid 轮换 session**(第二次 user_exists:true 补发新 session)——A 的 -100 与"被 B 轮换掉"一致;rec 域对 B 的 300011 与自伤行为模式(6 秒双 activate+3 秒内两 sid 连打 homefeed)或指纹级标记兼容,两者未分辨。旧 `300014+Verifytype=290` 样本(2026-11-26)与本轮 300011 同族。两条 sid 均不可用;结论:activate 签发的 session 未经"干净单次周期"验证,**下一次实验=全新身份 register→profile→bootstrap→activate(仅一次)→立即 homefeed**,known_signal 的 ug 字段回填服务端返回的 ug_info。
5. **干净单次周期 D2(2026-12-02,harness/clean_cycle_experiment.py,experiment-clean-cycle-1/)**:全新指纹 register→profile→bootstrap(activate 端点 mode-0 引导)→activate 恰好一次(200 code=0 签发)→3 秒后 homefeed 仍 `461/300011+Verifytype:290`。**自伤假设被证伪,签发即标记成立**:纯净设备单次 activate 也撞墙。同期 SSK 信封契约离线证实:activate 响应 `ssk`=base64(nonce[12]‖AES-256-GCM ct‖tag[16]),密钥=原始 X25519(activate 表单私钥, 服务端硬编码公钥 `2abd22ca…b26f`),无 KDF,明文 32B(`algorithm/crypto/aes_gcm.py` 纯 stdlib 实现+权威向量单测);native 消费位=Shield.j→prefs `{token}_sid_ssk_v3`+`Native.updateCachedSsk`,native 首请求=cold_start_config(带 client_public_key_base64)——这两点我们的流程此前从未做。
6. **D3 破墙(2026-12-02,experiment-clean-cycle-2/)**:同 D2,唯 bootstrap 移到 native 首请求位置——GET edith `/api/sns/v1/system/cold_start_config?need_user_info=true&has_displayed_translation_guide=false&client_public_key_base64=<临时 X25519 公钥,标准带填充 b64>` mode-0 → 406 → mode-4 challenge → 装 key 重试(盾验收 HTTP 200;业务 code=-100 会话层"未登录",activate 前无 sid,预期)→ activate 恰好一次(200,sid/uid+ssk 解密落盘)→ 5 秒后 **homefeed 200 code=0 共 10 notes(带 xsec_token)** → **search(edith v10)200 code=0:18 真实笔记+2 hot_query+1 问卷,带 xsec_token/真实作者**。**300011 未触发,"新匿名设备注册→homefeed+search 可用"首次走通**。与 D2 的 wire 差异仅=cold_start_config 引导位置+SSK 公钥请求(单样本,机制归因待复现);ug_info 本轮 device_types=[]/user_types=[1,100,101]。驱动 `clean_cycle_experiment.py --cold-start --exp-dir <dir>`(--skip-through activate 可续跑;搜索计数 bug 已修:v10 笔记嵌套在 items[].note)。
7. **D3b 复现(2026-12-02,experiment-clean-cycle-3/,用户要求切换全新设备系列)**:同 D3 流程,设备系列整体换成三星 Galaxy S23(SM-S9110/dm3q/Android 13,`artifacts/harness/device_profiles.py`——register 22 字段[x20/x25/x77/x123/x128]、profile 66 字段[x10/x12/x19/x20/x22/x123/x128/x144/x210]、mua 96 字段[x9/x10/x12/x19/x20/x22/x23/x24/x25/x30]、UA/分辨率/Configuration 串全部一致化,离线 12 项一致性检查)。结果与 D3 完全同形:register/profile 200 → cold_start 406→mode-4→重试 200(code=-100 预期)→activate 一次 200→homefeed 200(10 notes)→search 200(18 notes,首条「富士山迎来最佳赏味期」)。**D3+D3b 2/2 复现,D2 0/1:机制归因成立——cold_start_config 原生首请求引导(mode-0→406→mode-4→装 key)+SSK 公钥请求+单次 activate 是破 300011 风控墙的决定序列;设备系列不是变量**。SSK 消费(updateCachedSsk→libxyass)仍未做也照常 200。

## 6. 剩余开口

| 项 | 状态 |
|---|---|
| alias 串 | 运行时解密(0x155284 产物),未还原明文;hook t.b 入参可得 |
| ~~ECDSA 公钥登记通道~~ | **已排除**(§5.3 四候选全查无) |
| e_kk(≡x302) 拼装逐段 | publisher 0x35430C/0x3543A4 append+concat;帧槽 [X19+0x98]=游标+1、[X19+0xA4]=SSO len>>1;常见 MD5 组合爆破未命中;输入含样本外材料,需新 trace(publisher 在现有 trace 窗前运行) |
| X25519 keygen 现场 | **已闭环(2026-12-02 静态)**:写者 = func **1D63D8** 内 0x1DD100 `BL sub_5E8E88(X0=priv, X1=base, X2=&unk_8D68F0)`。全链:0x1DD0BC 经 GOT off_866B50+delta 解出 32B 基点常量 `09 00…00`(X25519 generator,@0x113C60)→ 0x1DD0DC 复制到栈 → 0x1DD0EC `sub_510E60(buf,0x20)` = **/dev/urandom 读 32B 私钥标量**(__read_chk+__errno 实证)→ 0x1DD100 写公钥;0x1DD124 第二次 `sub_5E8E88(priv, P2, &unk_8D68D0)` 写工作区(P2 亦 GOT 去混淆,槽值未重定位静态不可读);随后 0x1DD128 `sub_2E90FC` = now_ms 时间戳(与 e_now/e_cc 同源)。调用链:keygen 嵌在巨型 init 函数 **0x186B28**(0x2FCD0 CFF)内,由 **0x1B7324(func 0x1B67F8)** 以函数指针注册调用——早期初始化管线,故运行在 trace 窗前。核心 = 跳板 sub_5E8E88(0xFC 去混淆 maze,真实调用 0x5E8F5C `BLR X8`)→ **sub_5E8F84**(0x33EC,X25519 核心:51-bit limb,M=2^51−1 ×35、MUL×88+UMULH×65、归约常数 19×11)。约定 (a, b, out)——另一调用点 0x549E94(func 549B04)`(X0=&8D68F0, X1=[SP+0x38], X2=SP+0x68)` = 消费侧标量乘(ECDH 形)。 |
| sub_29B2FC(0x8B70) | 分发器 0x191EF0 在信封命令早期调用(trace 行 10596,单次,427 自身指令/387B 写),角色未定 |
| sub_50C2E4=sub_5E8E88 系列 | hex 编码器(÷16 查表);sub_50E2DC=Base64(÷3 魔数 0xAAAAAAAAAAAAAAAB) |

## 7. 证据边界

1. x303 生成链到协议语义级闭环:消息=hex(公钥)、算法=SHA256withECDSA、编码=Base64 NO_WRAP、缓存共享均有 trace+静态双证。
2. alias 明文、登记通道未证——不要声称可离线重算服务端校验结果;伪造场景按 §8 已实现的恒定化构造用同一密钥跨请求签名。
3. 本轮静态分析走 idalib 只读,未写 IDB 注解;待 live 实例(13337)恢复后补注:0x353A14/0x353A2C(e_tt/e_kk 写)、0x3540A0(公钥 hex)、0x1FE968/0x1F50DC(mua 读)、0x1C5C14/0x1C719C(register 读),并 idb_save。
