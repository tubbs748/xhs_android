# register 载荷装配规格(自建匿名设备视角)

2026-11-27。上承 [gid-register-input.md](gid-register-input.md)(样本解剖)与 [tiny-data-collection.md](tiny-data-collection.md)(采集面),本轮补齐:**e 块四个 Java 字段的生成器闭环、x86 复合摘要生产者、装配链路注解**。静态证据来自 live IDB + jadx(classes11/classes14 双视角,缺类已用 `jadx --single-class` 从 APK 补取)。

## 1. 装配管线(谁在什么时机做什么)

```text
任务链 0x2B7F88 → … → 0x2B80B4 → sub_2AF010(register worker,CFF,IDA 反编译在 0x2B0204 断)
  ├─ 0x2B0204: agg_basic  0x1CCCCC  ← 品牌/ABI/产品名 + statfs(/data,/sdcard)
  ├─ 0x2B0228: agg_ext    0x1CDADC  ← 其余采集(时间预算 1000ms;profile 是 2000)
  ├─ 0x2AFE84: serialize  sub_181A58 → 采集明文 JSON(样本 22 字段 1596B)
  ├─ 0x2AF7A0: packager   sub_1C03CC(明文, 1)
  │     d = Base64URL(PKCS7(AES-128-CBC(zlib(明文))))   [sub_1BFA48 四层]
  │     外层 a/c/g/k/p/s/u/v + e:
  │       0x1C6570: sub_31EED4(env, cls, mth, 0x9A6C3AE7, 0) → t.b → Java
  │       kud.j1.a() 返回 Map {sid, uid, device_id, rr}
  │       返回后 sub_5B3284 迭代读键,再补 cc/dd/kk/now/tt/vv(native)
  ├─ 0x2AF248: 外层 serialize → 最终上传 JSON(样本 10 键 1834B)
  └─ 0x2AFA4C: sub_1CB670 → as_url_get(2) → sub_1CA834 → data.g → gid setter
```

## 2. d 明文 22 字段:生产者与自建要点

**已闭环(可直接复现)**:

| 字段 | 生产者 | 处理 | 自建要点 |
|---|---|---|---|
| x20/x21/x25 | sysprop 链 0x2E89E8/0x31BCE4 | 原样 | brand/abilist/name,设备档案一致即可 |
| x231/x232/x236/x237 | statfs 0x2E51CC(/data)、0x2E536C(/sdcard) | f_blocks·f_frsize、f_bavail·f_frsize | 模拟器常两组相同;真机 /data≠/sdcard 时不能写等值 |
| x47 | /proc/sys/kernel/random/boot_id(0x2E9354,缓存 0x8DB3E0) | **末位截断 bug**(erase 尾字符,35 字符) | 自建要复刻这个截断:36→35 |
| x110 | /proc/sys/kernel/random/uuid(0x2E9588,缓存 0x8DB408) | 同上截断 | 每次启动变化,不能写死 |
| x49 | 包信息 0x2E97A8(字符串对象 0x8DA4C0) | 原样 | base.apk 安装路径,含随机化目录哈希 |
| x137 | 7 个运行时槽 0x8E2CB8..0x8E2CF0 各 4B 拼接 28B → MD5 大写 | 已逐字节复算 | 槽值是运行时指针/时间类值;复刻时须取自同进程内存语义 |
| x145 | gid 缓存 map(包名→gid) | JSON 对象 | 首次注册为空或旧 gid |
| x86 | **复合摘要 sub_2E33A4**(本轮闭环来源序) | 12+ 路源依序喂 sub_513094,输出 40 位大写 hex(SHA-1 形) | 576B 上下文由 xmmword_111090/1106D0/110F00/110980/110580 + 24 个 imm64 初始化;源=3 段证书类字节串(0x2E2610/0x2E283C/0x2E32BC)、Java 串(0x5C7828/40)、0x2F22A4、once 缓存(0x2CDAC8/2EA108/2CD16C/2CD080/2CCF94)、JNI 字符串(0x5BBBC0) |

**锚点已定位、语义未完全闭环(自建时先按样本值构造,重点场景用 hook 替换)**:

| 字段 | 锚点 | 已知 |
|---|---|---|
| x46(16 hex) | "Java 回调路径" | 形态=Settings.Secure.ANDROID_ID 经典格式,但未证据闭环,不得指定 |
| x76(int, 样本 8) | sub_2EBB68 ← 缓存 sub_2EAB18 | 整数;疑似 CPU 核数,未闭环 |
| x77("flame") | 属性读取链 | 与 x25 同值但来源未合并 |
| x85(64 hex) | 异步缓存 0x8DB7E8 | 完成标记/等待后读取;输入与算法未闭环 |
| x128 | config:/abi: 两行 | Android 资源配置+ABI 描述,采集 API 未还原 |
| x165(9 条)/x189(=x165["4"]) | 连字符 5 段记录 | 时间戳形-数值-hex 对-大数;对象定义未完成 |

**键名不是静态串**:xNN 键既不在蹦床解密目录也不在 .rodata,运行时计算('x'+数字)。所以不能用搜字符串的方式找装配点;按锚点函数定位。

## 3. e 块 10 键:Java 4 键闭环 + native 6 键

**Java 侧(kud.j1.a(),case 2,本轮闭环)**——config 装配在 kud.o1(`aVar2.f384015c = new j1(2)`):

| 键 | Java 来源 |
|---|---|
| sid | 游客态 `kcd.b.f280829a.d()`,否则 `uq.e0.f429674a.D().getSessionId()`(= 匿名用户会话) |
| uid | `kcd.b.f280829a.e()`(= userid hex) |
| device_id | `spc.r.e()`(app 侧 UUID) |
| rr | `String.valueOf(o1.f286982e)`(样本 "0") |

**native 补充(sub_1C03CC 内)**:cc(样本 52)、dd/now(毫秒时间戳,dd≈now-20s)、vv(2)、kk(32 位大写 hex,MD5 形)、tt(Base64 DER = ECDSA-SHA256 签名)。kk/tt 的生成算法未闭环——**这是自建设备里最需要运行时 hook 确认的两项**(涉签名链,对应 -18001 审计里 x303 验签假设)。

**Play Integrity**:n5.a(str, mode)=完整性取证(mode 1=classic,2=standard,3=跨进程 v5 receiver;CloudProjectNumber 来自 config f384012y,包名黑名单时 1004049939761)。失败返回短占位串——**不会阻断请求**,自建可先用占位。

## 4. 自建设备的实操分层

1. **可直接离线复刻**:分层加密(zlib→PKCS7→AES→b64url,与 mua 共用 sub_1BFA48 链)、x137、x47/x110 截断、statfs、sysprop 串、外层信封结构。
2. **按样本值构造 + 需要时 hook**:x46/x76/x77/x85/x128/x165/x180/x189、x86(源序已知,合成源值可先抄真机)。
3. **必须运行时确认**:e.kk/e.tt(签名链)、x85(异步缓存)—— Frida 门控点:sub_2E33A4 入口/出口、0x1C6570 回调返回值、sub_1BFA48 三层。
4. **时序**:冷启动 JNI_OnLoad 返回 → cfg → sub_1CDADC(1000) → register → sub_1CDADC(2000) → profile → prb(GLM 时间线);register 预算 1000ms。

## 5. 证据边界

1. e 块 native 6 键(cc/dd/kk/now/tt/vv)与 Java 4 键的分界已实证(回调点 0x1C6570 + kud.j1 反编译),kk/tt 算法未还原。
2. x86 的源清单来自函数调用序,每源的原始输入未逐一还原;不要在未运行对拍前声称可离线复算 x86。
3. d 域 8 个开放字段的锚点函数来自既有文档,本轮未新增反编译;字段值随路径/缓存/预算变化,22 是样本数不是协议常数。
4. kud.j1 是 o1 的合成 lambda(case 编号 2= SupplementInfo;同类还有 case 0/3 等);jadx_out 缺 classes14 文件时用 `jadx --single-class` 补取(/tmp/n1out 已生成 n1/j1 两份,未入库)。
5. IDB 注解已写回(x86/0x1C6570/0x2AF010/0x1C03CC 四处)并 idb_save。
