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

### 2.2 native 侧独有的 11 个命令

`0x041262F2, 0x05C321C7, 0x05E47912, 0x21198E5D, 0x3D919187, 0x3D94D519, 0x84D3C228, 0xBC10ED8F, 0xC9D78196, 0xD6FA5FB3, 0xD9E59606`

其中 **0x5E47912 即 x-mini wasm 入口**(见记忆/对拍文档:had.p→rjc.f.i→0x5E47912→libtiny wasm;该值既是函数地址也是命令常量,但 jadx 输出里无此十进制字面量 93354258,Java 侧传入路径未定位)。其余 10 个的 Java 调用者不在 jadx 产物中(可能经反射/由 native 自身触发/常量被计算),handler 语义未还原。

### 2.3 分发器内的子系统触达

- **sub_5AA004**:被分发器 BL 94 次,且其内部读 JavaVM 全局——native→Java(t.b)的调用助手。
- **once-init 对 sub_152BB8/sub_152CEC** 各 15 次:命令处理器内按需构造解密串。
- `pthread_create` ×1:某命令处理器内部起线程。
- 分发器内部直接调用 pkg_info(sub_2E97A8)@0x1B1C58。
- 26 个命令的标志槽→LDRB 消费点映射已写回 IDB(逐命令注释);handler 块的完整语义还原需逐命令走 CFF(后续工作)。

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
