# libtiny:init_array → JNI_OnLoad → JNI 函数链 与 设备数据处理

2026-11-27。本文把解密层目录([init-array-decrypt-catalog.md](init-array-decrypt-catalog.md))、JNI_OnLoad 清理([cff-jni-onload-cleanup.md](cff-jni-onload-cleanup.md))与采集面([tiny-data-collection.md](tiny-data-collection.md))串成一条静态链,并补齐本轮新证据:注册串的生产者、native 分发器的完整命令表、数据从采集到上载的调用层级。全部结论来自 live IDB(`libtiny.so.i64`,sha256 b5b85d75…ad483)静态分析;未做运行时验证的地方逐条标明。

## 1. 链路总览

```text
dlopen(libtiny)
  └─ .init_array 89 个构造器(全部普通代码,一次执行)
       ├─ once-init(LDARB 守卫→sub_152BB8 try-acquire→蹦床→store→sub_152CEC release)
       ├─ 49 个 tiny_str_* 蹦床 → 解密字符串/blob 写入 g_str_* 全局
       │    (API 路径、uniform_id、launch 时间、y1-y3、x8-x17、_J* 类型前缀、4 个二进制 blob)
       └─ 10 个 tiny_dec_* CFF 叶子(period-20 字节变换,闭式见 leaf_refs.py)
System.loadLibrary 返回后,ART 调 JNI_OnLoad(0x1B67F8)
  ├─ GetEnv(ChecksJNI 调用) → 要求 JNI 1.6
  ├─ 三个内联字符串工厂(与蹦床同构:alloc→拷 .rodata/立即数→叶子解密)
  │    jni_reg_class_name  0x1B99EC: 26B @0x1136E0, leaf 0x167EBC → "com/xingin/tiny/internal/t"
  │    jni_reg_method_sig  0x1B9904: 40B @0x1131B4, leaf 0x1B8E74 → "(I[Ljava/lang/Object;)Ljava/lang/Object;"
  │    jni_reg_method_name 0x1B9980: 立即数 0xA9,     leaf 0x16C080 → "a"
  ├─ FindClass(类名) + GetMethodID + RegisterNatives(仅注册一个 native:a → 0x186B28)
  ├─ GetJavaVM(&g_javavm @0x8E29A0)
  └─ 返回 0x10006(JNI_VERSION_1_6);失败路径 CSINV 选 0xFFFFFFFF
之后所有 Java↔native 交互都走:
  Java→native:t.a(int cmd, Object[] args)   @0x186B28(30 命令分发器,见 §2)
  native→Java:t.b(int cmd, Object... args)  Java 侧分发器,经 helper sub_5AA004 调用
```

要点:**JNI_OnLoad 的三个注册串不来自 49 蹦环目录,而是 JNI_OnLoad 内部以内联工厂形式直接调同一套 CFF 叶子**——0x8D2EE0/EF0/F00 三个 guard 全局的读写全部落在 0x1B67F8 内(xref 验证),蹦床目录之外的叶子调用点。三个串的解密已用 leaf_refs.py 离线逐字节验证。

## 2. native 分发器 t.a 的命令表(0x186B28)

0x186B28 起是一个 195KB 的巨型 CFF 函数([0x186B28,0x1B67F8),1930 个间接 BR;IDA 视为单一函数)。其命令分派习语:

```text
LDR  W8,  [X19,#0xA4]        ; 帧内命令槽(cmd 参数)
MOV  W9,  #<u32 命令常量>     ; MOVZ+MOVK
CMP  W8,  W9
CSET W11, EQ/LT
STRB W11, [X19,#0x1004..0x104B]  ; 每命令一个布尔槽(顺序分配)
BR   X8                       ; CFF 跳下一块
```

全区域扫描(CMP 寄存器对 + 前置 MOV-imm32;小立即数 CMP 全部 ≤23,是循环/长度比较,无小整数命令):**共 30 个命令常量**,标志槽落在 X19+0x100A–0x103B(26 个解析出槽,3 个槽未解析,1 个仅部分)。

### 2.1 Java 侧可见的 19 个命令(调用点已定位)

| 命令 (u32) | Java 调用点 | 形态 |
|---|---|---|
| 0x4712B46B | k3.a(boolean, String) → Boolean | native 校验 bool + Base64 字节 |
| 0x51299330 | r.java:321 `k3.c(1361679152, str, strArr)` | 异步:String + String[] |
| 0x5AC6F2BC | k3.a(long) | 传 long |
| 0x5C6E3C41 | z6.java:275 `k3.b(1550728257)` | 传感器监听注册(随后 y6.a 向 SensorManager 注册,类型 {1,6,9,5,2}) |
| 0x5E46CA15 | k3.a(byte[]) → byte[] | 字节变换 |
| 0x60EB1F94 | u7.java:77 onReceive `k3.b(1626021780)` | 广播接收事件通知,无参 |
| 0x6A727B85 | r7.java:11 字段初始化 → Long | native 给出时间基(供 r7.a 加密用) |
| 0x6CCB6C48 | s0.java:696 `k3.b(1825270856, int, String, long)` | DB 行事件(int + 派生名 + 时间戳;s0 遍历 cursor) |
| 0x7B2E6AA7 | a3.java:210/227/249 `k3.b(2066639527, b0.a(o7.a(str,UTF_8),0))` | 由字符串派生混淆路径(a3 文件管理) |
| 0xAA9875E3 | u7.java:648 `k3.b(-1432848925, JSONArray)` | 基站/信号信息数组上报(含 CellSignalStrengthTdscdma 解析) |
| 0xAF7E8F7F | k3.a(rjc.c) | 18 字段配置推送(int/bool/float/两字符串) |
| 0xB68F6E49 | k3.b(byte[]) → byte[] | 字节变换 |
| 0xB9C24427 | k3.a(int, String, String, boolean[], Object[]) | 复合查询 |
| 0xBBBF1769 | k3.c() void | 无参触发 |
| 0xD1B19F11 | r7.java:20 `t.a(-776888559, [long, byte[], byte[]])` | 以 0x6A727B85 的 Long 为绑定的双缓冲变换(载荷加密形态) |
| 0xDD520F7A | k3.d() → Boolean | 无参查询 |
| 0xE16A046F | k3.a(boolean) | 布尔开关 |
| 0xE3587B55 | k3.a(Object…) → t.a(-480740523, …) | **传感器数据批量投递**(z6.a(Map,startMs,endMs)) |
| 0xEF6349C8 | k3.a(Object) | 单对象传递 |

一致性验证:Java 侧仅有的两个 `t.b` 命令(0x1349D32D=k3.a(rjc.f.b)、0x7B2E0463=k3.b() → String)在 native 比较集中**不出现**——t.b 由 Java 处理,方向吻合。

### 2.2 原"native 侧独有"的 11 个命令(2026-12-02 全部定位 Java 生产者)

`0x041262F2, 0x05C321C7, 0x05E47912, 0x21198E5D, 0x3D919187, 0x3D94D519, 0x84D3C228, 0xBC10ED8F, 0xC9D78196, 0xD6FA5FB3, 0xD9E59606`

| 命令 | Java 生产者 | 语义 |
|---|---|---|
| 0x041262F2 | `rjc.f.h(str)` ← kvd/p.java:82 `getPeerPrincipal()` | TLS 服务端证书主体(DN)喂给 native |
| 0x05C321C7 | `rjc.f.e()` ← kud/o1.d 结尾(474 行) | tiny 初始化完成触发(启动周期冲刷) |
| 0x05E47912 | `rjc.f.i(key,url,body)`(had.p 链) | **x-mini 四头 wasm 入口** |
| 0x21198E5D | had/g.onMessage ← longlink `sec_challenge` 下行 | 服务端长连接推送(String body)入 native |
| 0x3D919187 | **pad/d.java:293**(海外 flavor 初始化) | 6 字段配置推送 `{a,b,f,m,r,x}`(pad.d=rad.a 海外 init,rjc.c 构建后附加) |
| 0x3D94D519 | had/q.intercept(OkHttp) | TLS 对端证书链 `peerCertificates()` 喂给 native |
| 0x84D3C228 | `rjc.f.g(inChina, region)` ← **kud/t1 登录事件**(x5b.a.c "source=LOGINED") | **登录/地区切换**:handler=sub_1B9B80(0x197B3C 调用点,CMP@0x188710,flag 槽 X19+0x13DE) |
| 0xBC10ED8F | kud/o1.t(vx8.b)(830 行) | 定位推送(lat/lon/alt/h/v/bearing/time/provider/count/mock 10 参) |
| 0xC9D78196 | a3.java:95(文件管理,z92 条件二选一) | 文件事件(long, String);另一分支 -2110069080(=0x8233_??)同形态 |
| 0xD6FA5FB3 | t.a(long)(t.java:1169) | 时间基 Long 主线程续传(0x5AC6F2BC 的 Handler 回投) |
| 0xD9E59606 | `rjc.f.d(int)` → Map<String,Long> | 端点计数器快照查询 |

附带修正:0xE16A046F(§2.1 表"布尔开关")真实语义 = **前后台切换**(com/xingin/tiny/internal/r.java:202 onActivityStarted→k3.a(true)、:246 onActivityStopped→k3.a(false)),非登录标志。

### 2.2b 登录状态进入 libtiny 的唯一通道(0x84D3C228 闭环)

```text
登录成功 → OneApp 地区服务 x5b.a.g() 分发(isOversea=!"CN".equals(region))
  → kud/t1.a(isOversea)  "action=switch source=LOGINED inChina=..."
  → rjc.f.g(inChina, region)(f384042g/f384043h 去重;后置 z6 传感器补采样触发)
  → k3.b(0x84D3C228, Boolean, String) → t.a → native 分发器
  → handler@0x197B3C: sub_1B9B80(bool, region_str)
      ├─ byte_8D2F10 = inChina&1      — as 集群域名选择子
      ├─ xmmword_8D2C90 = region 串   — 地区字符串全局
      ├─ off_859720 ⇄ byte_8D2F11/8D2F1A — 9 端点"已请求"标志表整体互换
      ├─ sub_1B9DE0 重建端点表;condvar 唤醒 9 个等待中的请求 worker
消费者: sub_2D3A80(id) = as 端点 URL getter:
      byte_8D2F10==0 → qword_8D6A10[0..8](xiaohongshu.com 表)
      byte_8D2F10==1 → qword_8D6A60[0..8](rnote.com 表)
```

**结论(登录 × x-mini)**:登录后进入 libtiny 的只有 (inChina, region) 二元组,用途=as 集群 9 端点域名切换+端点状态重置。**x-mini-sig 消息(method\npath\nquery\ndigest\nmua)、s1、mua 96 字段、gid 的任何输入都不含 sid/uid/ssk/cookie**——native 侧不存在接收登录身份的命令。登录身份(sid/ssk/SUE/id_token)走的是 shield 链:LoginResponse{B=sid, f59466z=ssk} → fs/d.g → AccountSskClient → `Shield.j(token,"main",sid,ssk)` + `Native.updateCachedSsk(sid,ssk)` 喂 libxyass;xy-common-params 携带 sid/SUE/id_token(见 xy-headers-sources.md)。间接效应:登录后 query 变大(common params 增字段),query 是 sig 消息第 3 段 → x-mini-sig 值随之变化,属请求内容变化的连带,非登录专用输入。

**gid 侧流**:native 生成 gid → t.b(0x748C31A4) → Java 静态存储 t.f(setter t.a(String),监听器槽 t.h 经 0x1349D32D 注册) → xy-common-params 构建器 au6/d.java:413(case 9, `ta2.e.GID`)经 `rjc.f.b()`→k3.b()→t.b(0x7B2E0463)→t.g() 读取,以 `gid` 参数进 common params。即**匿名 gid 也会随登录后的请求一起发送**。

### 2.3 分发器内的子系统触达

- **sub_5AA004**:被分发器 BL 94 次,且其内部读 JavaVM 全局——native→Java(t.b)的调用助手。
- **once-init 对 sub_152BB8/sub_152CEC** 各 15 次:命令处理器内按需构造解密串。
- `pthread_create` ×1:某命令处理器内部起线程。
- 分发器内部直接调用 pkg_info(sub_2E97A8)@0x1B1C58。
- 26 个命令的标志槽→LDRB 消费点映射已写回 IDB(逐命令注释);handler 块的完整语义还原需逐命令走 CFF(后续工作)。

### 2.4 native→Java 桥 t.b 的选择子全表(2026-12-02 闭环)

机制:`t.b(int cmd, Object... args)` = native→Java 的**选择子分发回调**。native 经 sub_31EED4(CallStaticObjectMethodV 包装,jclass/jmethodID 缓存 qword_8E2B10/8E2B18,方法=`t.b`)或助手 sub_5AA004 调用;**case 常量 = selector 的 u32 值**(6 个已知锚点+57 全部选择子对 sparse-switch payload 双向验证)。全库直呼 sub_31EED4 的调用点 **206 处,57 个不同 selector**。部分 case 参数走通用反射桥 l4(loadClass/invoke/字段读,可带 byte[] dex),即"native 报 selector+参数、Java 侧查表后还能继续反射"的两级桥。

**权威 case 表来源=classes11.dex 内 t.b 的 sparse-switch payload(72 keys)**——**jadx 漏渲染 case −946470718(0xC79600C2)**,勿再以 jadx 标签全集为准。

native 实际使用的 57 个(按语义分组,☆=高频):

| 组 | selector | case(int) | Java 生产者 |
|---|---|---|---|
| 框架 | ☆0xDE84C8DA ×13 | −561723174 | rjc.f.a() = Context |
| 框架 | ☆0xDEB94936 ×13 | −558282442 | Handler post 重入 t.b/t.a(异步切线程) |
| 身份 | 0x9A6C3AE7 | −1704183065 | kud.j1.a() = Map{sid,uid,device_id,rr}(register e 块四键) |
| 身份 | 0x748C31A4 | 1955344804 | t.a(String) = **set gid** |
| 签名 | ☆0x50B439FD ×11 | 1353988605 | t.h() = PackageInfo(GET_SIGNATURES / API28+ GET_SIGNING_CERTIFICATES,cache) |
| 签名 | 0xDBA2FE4B | −610075061 | t.a() = 签名首证书→MessageDigest→byte[] |
| 签名 | 0x8D973C37 | −1919468489 | 签名→MessageDigest→**小写 hex 串**(digest 名=q7/r7 native 解密串) |
| keystore | 0xF9BA5BD7 | −105227305 | e4.c() = KeyStore 懒初始化(kk 链入口,见 register-payload-construction.md §3) |
| keystore | 0x6BC2503A | 1807896634 | e4.a(alias,msg) = SHA256withECDSA+Base64 = **x303≡e.tt** |
| 包信息 | 0xD1848A14 | −779843052 | getPackageName() |
| 包信息 | 0xF6734A2 | 258421922 | t.d() = dataDir |
| 包信息 | 0xD186A431 | −779705295 | u6.e().a(pkg,int) = getPackageInfo |
| 网络 | 0xF3480A34 | −213382604 | n3.c = 每网 NetworkInfo 类型名[](18 槽) |
| 网络 | 0xA952D4F7 ×2 | −1454189321 | n3.d = LinkProperties[](每网) |
| 网络 | 0x89FBA61C | −1979996644 | n3.e = NetworkCapabilities→int |
| 网络 | 0x4ECDBB4E | 1322105678 | n3.b = String[](b(ctx,cm) 派生) |
| 屏幕 | 0x13B5AFEE | 330674158 | t.i() = "W×H×dpi"(DisplayMetrics,cache) |
| 屏幕 | 0xABDFFC88 | −1411384184 | t.f() = 屏幕/资源 JSON(密度/xdpi/ydpi/screenLayout/DisplayMode/反射 Display 私有字段) |
| 屏幕 | 0x1C8F157 | 29946199 | t.e() = DisplayCutout int[20](API29+) |
| 设备桥 | 0x2F21F650 | 790754896 | u6.a(String) |
| 设备桥 | 0x4CF576ED | 1291155181 | u6.f() |
| 设备桥 | 0x4F2CBB07 | 1328331527 | u6.g() |
| 设备桥 | 0x7C864647 | 2089174599 | u6.d().h() |
| 提供者 | 0x3E82D506 | 1048761606 | rjc.b.a() = String[](kud.r1 实现=xy-common-params 键表 u1) |
| 提供者 | 0xC6659A34 | −966419916 | rjc.b.c() = long[](kud.r1 未覆写→null) |
| 提供者 | 0xCE1D5C69 | −836936599 | rjc.b.d(int,bool) = Pair<Long,String>(同上) |
| 提供者 | 0xDB5A4136 | −614842058 | rjc.b.f(int) = Integer(同上) |
| 无障碍 | 0x5D29D649 | 1563022921 | **i.a(ctx) = 已启用无障碍服务枚举 JSON**(包名/服务名/label)——旧"i.a=MD5 助手"猜测作废 |
| IO | 0x9FB99977 | −1615226505 | asset→cache 目录拷贝→路径 |
| IO | 0x8548388A | −2058864502 | new b3.d(String,String[]) |
| IO | 0xDA6F71EE | −630230546 | b3 初始化 |
| IO | 0x67D36A0D | 1741908493 | b3.b(String) bool |
| IO | 0x5A7058DF ×2 | 1517312223 | b3.d 写(ByteBuffer/int+long) |
| IO | 0xD8776189 | −663264887 | a3.a(b3.d,long,bool,str) |
| IO | 0x5451FB50 | 1414658896 | a3.a(String[],long,bool,str) |
| IO | 0x68B3A77 | 109787767 | a3.a(Pair[],long,bool,str) |
| 定时 | 0xB44A40F8 | −1270202120 | u7 init + 1 分钟 Timer |
| 定时 | 0xB0A8DD2C | −1331110612 | new g8.a(long) |
| 定时 | 0xE352B02 | 238365442 | new h0(String,long,long,int[]) |
| 定时 | 0x6BF0A7AF | 1810933679 | new a7.a(long×5) |
| 反射桥 | 0x3F0AAE1B | 1057664539 | l4.a(String) loadClass |
| 反射桥 | 0x1BA47B10 | 463764240 | l4.a(String,bool,ClassLoader) |
| 反射桥 | 0x6C5AD9A6 ×2 | 1817893286 | l4.a(Class) |
| 反射桥 | 0xE3B41CCD | −474735411 | l4.c(Class,String) 字段 |
| 反射桥 | 0x6850B56C ×2 | 1750119788 | 静态字段读 l4.a(Class,String).get(null) |
| 反射桥 | 0x824A3085 | −2109067131 | l4 反射 invoke(Class,byte[],args) |
| 反射桥 | 0xB8DFB65E | −1193298338 | l4 反射 invoke(String,byte[],args) |
| 反射桥 | 0x654C7585 | 1699509637 | l4.a(Class,byte[],String) |
| 反射桥 | 0x8D97C70A | −1919432950 | b5.a 包装转换 |
| 杂项 | 0xA2321F58 | −1573773480 | y1.a(bool,bool,str,str,byte[],Map) |
| 杂项 | 0x2FB281BD | 800227773 | b2.f164799f.f164801b |
| 杂项 | 0x26D6E976 | 651618678 | d0.f164886d.f164888b |
| 杂项 | 0x1E0C968 | 31508840 | v6.a(int, l4.a(t.class,args)) |
| 杂项 | 0x15BCFF99 | 364707737 | z6.i(int,int,float,long,long) |
| 杂项 | 0xF5DAF22D | −170200531 | r3.a() |
| 线程 | 0xD1BDE1BE | −776085058 | Handler post 重入(变体) |
| 线程 | 0x254F3B7E | 625949566 | Handler post t.a(long) |

Java 侧有 case 但 **native 不调用**(15 个,9.54.0 为 Java 内部或死路径):Biometric canAuthenticate(0x891A2AE2)、Resources(0x96C6AB40)、**摄像头 JSON**(0x9C28A726)、n3.f(0xA39EEBA0)、asset 字节(0xB169A360)、dex 路径(0xB522DE60)、rjc.f.c().c()(0xC79600C2=jadx 漏渲染的 −946470718)、rjc.b.h 埋点(0xD8703A35)、**k()=Build.DEVICE/PRODUCT/FINGERPRINT/BOARD+rab.b 哈希**(0xEB8E8454)、u6.b()(0x0BE11446)、gid 监听注册(0x1349D32D,Java 侧 k3.a 用)、**n5 Play Integrity(0x4B389819,Java 侧调用)**、刷新率 d3.a(j())(0x6A66FD76)、e4.b()(0x6BC102BD)、get gid(0x7B2E0463,Java 侧 rjc.f.b()→k3.b() 用)。

**采集面判定(与用户记忆对照,2026-12-02)**:① **APK 签名=确认**,双通道(PackageInfo→证书字节→digest byte[]/hex 串,native 高频调用);② **wifi/网络=确认**(n3.c/d/e/b 四 selector + x43/x112);③ **电量=阴性**(t.b 无 battery case、libtiny 无 BatteryManager/power_supply/dumpsys 字符串——9.54.0 匿名通道不采电量,主 app 的 BatteryManager 在 vl1/o 等业务类,不进本通道)。摄像头/Biometric/Build 哈希 case 存在但 native 不调用。

## 3. 设备数据:采集 → 处理 → 上载

采集面(采什么)见 [tiny-data-collection.md](tiny-data-collection.md):142 个去重字段、native 采集器地址表、Java 桥命令、传感器管线。本文补调用层级(怎么处理):

```text
输入源(三层)
  native 直采:sysprop(0x2E89E8/0x31BCE4)、statfs /data /sdcard(0x2E51CC/0x2E536C)、
              boot_id/uuid(0x2E9354/0x2E9588)、pkg_info(0x2E97A8)、UA(0x2E4174)
  Java→native 命令:基站 JSONArray(0xAA9875E3)、DB 行事件(0x6CCB6C48)、
              传感器批量(0xE3587B55,类型 1/2/6/9,20s 窗口/601s 周期,z6 管线)、
              广播事件(0x60EB1F94)、配置推送(0xAF7E8F7F,18 字段)
  状态键全局:uniform_id / first_last_launch / launch_count / y1-y3 / x8-x17(解密层产出)

聚合层
  0x1CCCCC 基础聚合 → sysprop/statfs
  0x1CDADC 扩展聚合(带异步等待)→ sysprop×8/boot_id/uuid/pkg_info/UA
  字段装配:sub_2BBB44(json member)被 0x1DF15C(~90 处)、0x2150F8(~140 处)、
           聚合器、打包器大量调用

worker 层
  0x1DF15C:消费 JavaVM(attach)+ 状态键蹦床第二调用者 + 大量字段装配 —— 常驻 worker/初始化
  0x2150F8:第二大数据装配函数(同样 attach JavaVM)
  sub_2AF010(register worker,由 0x2B80B4 调):先 agg_basic 后 agg_ext

加密与打包
  r7:0x6A727B85 取时间基 Long → 0xD1B19F11 做双 byte[] 绑定变换(载荷加密形态)
  sub_1C03CC(upload packager,0x33xxxx-0x35xxxx 上传段 4 个调用点):组包,
    内部大量 json_member;下行接 API 路径全局(api/v1/{register,profile,dvf,cfg,prb,evd}/android)

网络出口
  打包后的 body 走 libtiny 自有网络栈端点(register/profile/…);这些请求随后经过
  libxyass 拦截链(见 shield-initialization.md)——libtiny 不自己算 shield。
```

**边界(未验证,不得过度声明)**:① 每个命令 handler 的完整语义只做了"调用点形态+标志槽映射",未逐字节还原;② 11 个 native-only 命令的触发方未知;③ 0x6CCB6C48 的 DB 事件中 cursor 来源(s0 查询哪张表)未追;④ "采集字段↔JSON 键"的逐字段对应仍以 tiny-data-collection.md 的证据边界为准,本文层级图不改变其结论;⑤ 传感器类型表 {6,6,9,5,2}(z6 静态初始化实际写入值)与文档早前记录 {1,2,6,9} 有出入,以 z6.java:107-131 的 iArr 赋值为准([1]=6 由异常路径决定,常态 [0]=6)。

## 4. 本轮写回 IDB 的内容(已 idb_save)

- 30 条命令注释(每条:命令值 + Java 调用点 + CMP 地址)挂在各比较点;
- 三个字符串工厂重命名 `jni_reg_class_name/jni_reg_method_sig/jni_reg_method_name` + 注释(含密文地址、叶子、明文);
- 0x186B28 函数注释(分发器结构 + 习语);0x1B67F8 注释(JNI_OnLoad 注册链);0x8E29A0 注释(JavaVM 及 10 个消费函数)。
- 脚本:[artifacts/scripts/ida_annotate_dispatcher.py](../artifacts/scripts/ida_annotate_dispatcher.py)
