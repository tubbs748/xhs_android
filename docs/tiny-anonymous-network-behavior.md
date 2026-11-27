# libtiny 匿名设备/匿名用户 网络行为

2026-11-27。全部结论来自 live IDB(`libtiny.so.i64`,sha256 b5b85d75…ad483)静态分析;URL 明文用 [leaf_refs.py](../artifacts/scripts/leaf_refs.py) 闭式逐字节解出(18/18 全部可打印)。与 [gid-register-input.md](gid-register-input.md)(register 请求解剖)、[user-activate.md](user-activate.md)(Java 匿名用户激活)、[xiaomi-anonymous-registration-audit.md](xiaomi-anonymous-registration-audit.md)(实测审计)互补;IDB 注解见 [ida_annotate_as_urls.py](../artifacts/scripts/ida_annotate_as_urls.py)。

## 0. 一句话

libtiny 只负责**匿名设备**(gid/uniform_id);匿名**用户**(userid/session)是 Java 侧 `/api/sns/v1/user/activate`。两者经 register envelope 的 `e` 字段回填(`e.sid`/`e.uid` = Java 会话)完成绑定。libtiny 的自有后端是 **AS 集群**:`as.xiaohongshu.com`(国内)与 `as.rnote.com`(海外),同一套 9 端点。

## 1. 端点矩阵(9×2,全部解密验证)

| idx | 路径 | as.xiaohongshu.com | as.rnote.com | 构建器(xs / rn) |
|---|---|---|---|---|
| 0 | api/v1/profile/android | ✓ | ✓ | 0x2D0E0C / 0x2D0978 |
| 1 | api/v1/cfg/android | ✓ | ✓ | 0x2D0D88 / 0x2D08FC |
| 2 | api/v1/register/android | ✓ | ✓ | 0x2D0D04 / 0x2D0880 |
| 3 | api/v1/evd/upload | ✓ | ✓ | 0x2D0C88 / 0x2D0804 |
| 4 | api/v1/prb/android | ✓ | ✓ | 0x2D0C04 / 0x2D0788 |
| 5 | api/v1/dvf/gch/android | ✓ | ✓ | 0x2D0B80 / 0x2D070C |
| 6 | api/v1/dvf/vat/android | ✓ | ✓ | 0x2D0AFC / 0x2D0690 |
| 7 | api/v1/dvf/vav/android | ✓ | ✓ | 0x2D0A78 / 0x2D0614 |
| 8 | api/v1/dvf/vab/android | ✓(`//api` 双斜杠) | ✓(`//api` 双斜杠) | 0x2D09F4 / 0x2D0598 |

- 每条 URL 是**完整字符串(含域名)**,由内联蹦床工厂解密:alloc(0x150E44)→copy(0x5F69F4)→leaf 解密→返回。密文在 .rodata 0x114C5C–0x114FB0,18 段共用 6 种 CFF 叶子(0x1673C0/0x168A04/0x1853FC/0x1B76CC/0x1B8188/0x1B8E74)。
- `//api` 双斜杠在两个域的 vab 上都存在——SDK 自身的拼接瑕疵,请求时服务端按规范化路径处理(实测 gid 流程正常,见 gid 文档)。

## 2. URL 基础设施(0x2D3A80,已命名 as_url_get)

```text
as_url_get(int idx) -> const char*      idx = 上表 0..8
  ├─ 懒建表1 byte_8D6A08 守卫 → qword_8D6A10[9]   = xiaohongshu 表
  ├─ 懒建表2 byte_8D6A58 守卫 → qword_8D6A60[9]   = rnote 表
  ├─ off_859720[idx] = 1                          (used 标记)
  ├─ 覆盖哈希表 0x8D2C90(key)/0x8D2CA8(map):命中则记 pending override
  ├─ byte_8EA468 == 1 → 返回覆盖串 xmmword_8D2CE8[24*idx](或 qword_8D6AA8 回调)
  └─ 否则 byte_8D2F10 ? 表1[idx] : 表2[idx]
```

**域切换器 as_set_domain(0x1B9B80)**:写 byte_8D2F10;把 off_859720 换成 0x8D2F11(xs)/0x8D2F1A(rn)两张 used 位图;域键串写 0x8D2C90、重建覆盖 map;对已取过且带覆盖的 idx 广播 pthread_cond(9 个 cond @0x8D308C、mutex @0x8D2F24)唤醒在途 getter。调用者:0x1B9A60(分发器 + 0x5DB404)。

**分发器内的命令 handler**:t.a 分发器(0x186B28)有两处**内联 set_domain**(0x189430、0x1A5B0C:同款写开关+换位图+写域键串)和一处**覆盖门写入**(0x1A55F4 STLRB release 语义)——即存在专门配置域名/URL 覆盖的 t.a 命令(对应命令常量因 CFF 块分散本轮未钉出,归属到 native-only 命令集)。含义:**Java/服务器可通过命令在运行时切换国内外域、下发任意端点 URL 覆盖**。

## 3. 每端点发送者与触发链

```text
register (idx2)
  0x1CB670(请求构建,as_url_get(2) @0x1CB6D4)
    ← sub_2AF010(register worker:聚合→r7 加密→打包,见 gid 文档)
    ← 0x2B80B4 ← 0x2B807C ← 0x2B8048 ← 0x2B8008 ← 0x2B7FC0 ← 0x2B7F88
    (任务对象/std::function 链,.data.rel.ro 函数指针表 0x856850/58/60)
  响应:data.g → gid setter;预算 1000(gid 文档已证)

profile (idx0)
  0x2895C8(as_url_get(0))
    ← 0x28AB80 —— 孤儿任务入口(零代码/数据 xref、非导出;经计算指针触达)
  上传扩展设备档案;响应侧 uniform_id 持久化(gid 文档预算 2000)

cfg (idx1)
  0x28B694(as_url_get(1))
    ← 0x28AEA0 ← 0x28AB80(与 profile 同任务)
    ← 0x28BBD8 ← {0x28EE90 编排器, 0x2B08E8}
    ← 0x2B6B98 ← 0x2B6B44(任务链)
  响应驱动:rjc.c 18 字段配置推送(t.a 0xAF7E8F7F)、域切换/覆盖命令

evd/prb/dvf(vat/vav 经通用通道)
  0x28CC08(通用 sender)← 0x28BBD8(编排器)/ 0x2B537C ← {0x2B1548, 0x2B5300}
  wrapper 链:0x2D36F4 → 0x2D37CC → 0x2D3994 → as_url_get(动态 idx, X20)

dvf/gch (idx5)、dvf/vab (idx8) 专用通道
  0x3564EC / 0x35D190 ← 0x355034 ← {0x352F08(sdswncxqwcbt2 消费者), 0x3635D4}
  0x3635D4 又被编排器 0x28EE90(0x28EE90–0x29ADC8,47.5KB)引用
```

出口统一:body 走 libtiny 网络包装(sub_1CA834 一系),随后经 libxyass 拦截链加 shield 头(shield-initialization.md)——libtiny 不自己算 shield。

## 4. 生命周期时序(匿名设备)

1. dlopen → init_array:89 个构造器解密全部 URL 密文源、状态键(uniform_id、first/last_launch_time、launch_count、y1-y3、x8-x17)、sdsw 串。
2. System.loadLibrary 返回 → JNI_OnLoad → 注册 t.a;GetJavaVM。
3. native worker 起(register 任务链 0x2B7F88…):无 gid 时先 **register**(idx2;envelope `e` 带 Java sid/uid)。
4. **profile**(idx0)+ **cfg**(idx1)任务(0x28AB80):档案补全 + 拉配置。
5. cfg 响应可下发:18 字段配置(t.a 0xAF7E8F7F)、**域切换**(t.a→as_set_domain)、**URL 覆盖**(t.a→覆盖门)。
6. 周期/事件流:**evd**(idx3)证据上传、**prb**(idx4)、**dvf×4**(idx5–8)——编排器 0x28EE90 与 0x352F08 驱动。
7. 并行:Java 侧 LoginApplication→uq.e0.s→`/api/sns/v1/user/activate`(匿名用户),成功后 sid/userid 经后续 register/profile envelope 回填。

## 5. sdswncxqwcgg / sdswncxqwcbt2

两个 12 字符小写串(init_array 解密产出,全局 0x8D2608/0x8D2620,缓存槽 0x8D25F0/0x8D25E8):
- `sdswncxqwcgg` 消费者 0x2139DC(大数据装配 worker 0x2150F8 的子函数);
- `sdswncxqwcbt2` 消费者 0x5D0A18 ← 0x5CFF98(分发器助手区)与 0x352F08(dvf 编排)。
不参与 URL 组装。形态像**混淆特征串/功能开关名**(gg≈?"guide"?,bt2≈?"b-t2"?)。边界:准确角色未钉死,不得臆断。

## 6. 证据边界

1. URL 矩阵 18/18 由闭式解密还原,与 IDB 内 leaf 调用一一对应——**高置信**。
2. idx 映射:idx2(register)由发送器反编译实证;其余 8 个由两表构建顺序对称推得(两表同序构建)——**高置信**。
3. 各发送器的触发链到任务对象/std::function 为止(0x856xxx .data.rel.ro 指针表多态调用),**精确 Java 时机未逐一线钉**;0x28AB80 零引用属计算指针调用。
4. 域切换/覆盖的 t.a 命令常量未钉出(CFF 块分散);机制本身(谁写哪个全局)已实证。
5. sdsw 串角色未定(§5)。
6. dvf 四个子路径含义(vab/vav/vat/gch)为服务端语义,静态不可知。
