# libtiny.so 静态分析（x-mini 请求头参数生成）

> 分析对象: `artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so`（9,235,824 字节, arm64, imagebase 0x0）
> IDA Pro 9.2 + MCP, sha256 `b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`
> 日期: 2026-11-25。静态证据地址可直接在 IDA 复核；§2 的原始 ELF 离线 JNI 探针另行标明，不等同于真机执行。
> 相关既有产物：init 模拟结果 `artifacts/emu_out/`（init_report.json / strings_heap.txt / globals_dump.json）、装载流程判定 [03](03-libtiny-emulation-wasm.md)、跳转修复 [04](04-indirect-jump-patching.md)。

## 1. 结论速览

libtiny.so 是小红书的设备风控引擎：**C++ 宿主 + WAMR 派生的定制 WebAssembly 运行时 + 定制 Lua 运行时**。后续原始 ELF 探针确认 WASM 模块格式使用 `00 ELF` magic、私有 section/opcode 映射和导入/导出名称 XOR `0xAB`（Custom 名称除外）；之前 wasm3 的判断已撤销。x-mini 算法的模块归属及真实 WASM 载荷来源尚未闭环。已恢复宿主 wrapper 表（§5），装载细节与验证见 [03 §5](03-libtiny-emulation-wasm.md#5-实际模块装载流程与标准性判定)。Lua 的 12,787 字节内嵌启动包已恢复，含 main/utils.json，负责 pull_ramos 拉任务、下载/解密执行和 push_banks 汇报；`__p__` 的实际任务尚未取得；另已从匿名可访问的 `__c__` CDN 链捕获并恢复 281 字节 Lua，仅取包名/时间及固定标记，详见 [03 的 Lua 分析 §6.6](03-libtiny-emulation-wasm.md)。此前 `.enc` 是 WASM 来源候选的判断已撤销。不能据此把 x-mini 算法归给 Lua。

## 2. Java 侧调用链（jadx 证据）

| 环节 | 类/文件 | 证据 |
|---|---|---|
| so 加载白名单 | `com/xingin/xhs/socompress/SoLoadProxy.java` | 列表含 `new i("tiny", "", true)` |
| HTTP 拦截器 | `com.xingin.shield.http.XhsHttpInterceptor` | `tob/i.java:130` 用它包一层 OkHttp 后收集产出头 |
| shield 的 so | `Shield.java:75` | `f164265e = {120,121,97,115,115}` = **"xyass"** → shield 壳是 libxyass.so，非 libtiny |
| 头名清单 | `gua/x.java:20` | `x-mini-sig, x-mini-mua, x-mini-gid, xy-common-params, shield, xy-platform-info...` |
| 剥旧头拦截器 | `lva/w.java:22-24` | `removeHeader("x-mini-mua"/"x-mini-sig"/"x-mini-gid")` |
| SSK 密钥协商 | `com/xingin/shield/ssk/X25519KeyExchange.java:127` | `native byte[] x25519Native(byte[], byte[])`（属 libxyass） |

注：`com.xingin.shield.http.Native` 的 `initialize/intercept/getTimeOffsetMillis` 等由 **libxyass.so** 实现（765KB）。libtiny.so 与 libxyass 无 DT_NEEDED 依赖关系，libtiny 由 Java 侧单独加载，实际绑定类为 `com.xingin.tiny.internal.t`，证据如下。

### 2.1 JNI_OnLoad 的实际注册结果

`JNI_OnLoad = 0x1B67F8`，FDE 范围 `0x1B67F8..0x1B76CC`。在**原始、未补丁的 libtiny.so** 中执行该入口，并用明确的 JavaVM/JNIEnv 表模拟 JNI 服务，捕获到一条注册项：

后续已将本函数的 54 条混淆 BR 清理为直接控制流，并完成原始/清理后的注册行为差分，ELF、验证范围及 IDA 辅助脚本见 [JNI_OnLoad 的 CFF 清理与验证](cff-jni-onload-cleanup.md)。

| 字段 | 捕获值 |
|---|---|
| FindClass 类名 | `com/xingin/tiny/internal/t` |
| 方法名 | `a` |
| JNI 签名 | `(I[Ljava/lang/Object;)Ljava/lang/Object;` |
| native 入口（模块偏移） | `0x186B28` |
| RegisterNatives 数量 | `1` |
| 成功返回 | `0x10006`，JNI 1.6 |

相应 Java 声明为 `public static native Object a(int command, Object... args)`；ARM64 native 参数依次为 `X0=JNIEnv*`、`X1=jclass`、`W2=command`、`X3=jobjectArray`，返回 `jobject`。`Object...` 在 JNI 中就是 `Object[]`。

此前全量 JADX 输出漏掉了这个类。现在从原 APK 的 **classes11.dex** 单独恢复了 [TinyBridge.java](../artifacts/emu_out/jni_audit/TinyBridge.java)，并直接解析 DEX 方法表交叉验证：[dex_bridge.json](../artifacts/emu_out/jni_audit/dex_bridge.json) 中 method index `18995` 的 name/descriptor 与注册表一致，access flags=`0x189`（public/static/native/varargs），code offset=`0`。此结论不依赖 JADX 对方法体的恢复质量。

### 2.2 OnLoad 控制流与失败路径

| 原始调用点 | 操作 | 后续处理 |
|---|---|---|
| `0x1B69C0` | `vm->GetEnv(&env, 0x10006)`，VM 表 `+0x30` | 非零返回 `-1` |
| `0x1B7164` | `env->GetJavaVM(&vm_out)`，JNI 表 `+0x6D8` | `0x1B7198` 将 vm_out 存到 `qword_8E29A0`；未见检查 API 返回码 |
| `0x1B7254` | `FindClass("com/xingin/tiny/internal/t")`，JNI 表 `+0x30` | NULL 返回 `-1` |
| `0x1B7340` | `RegisterNatives(clazz, methods, 1)`，JNI 表 `+0x6B8` | 0 返回 `0x10006`，非零返回 `-1` |

注册表在栈上构造，仅有一个 24 字节的 `JNINativeMethod` 三元组。`0x1B7324` 取 `0x186B28` 地址，`0x1B732C` 写入 fnPtr 槽，`0x1B7310` 设置数量 1。表本身不是静态 `.data` 数组，搜索明文三元组会漏掉它。JNI 槽位按 [OpenJDK jni.h](https://github.com/openjdk/jdk/blob/master/src/java.base/share/native/include/jni.h) 的函数表顺序核对，不能把 JavaVM 的 `+0x30` 与 JNIEnv 的 `+0x30` 当作同一 API。

等价流程见 [JNI_OnLoad.recovered.cpp](../artifacts/emu_out/jni_audit/JNI_OnLoad.recovered.cpp)。这份代码用于阅读，不是替换库或可直接编译的源码。已观察到的成功路径只做取得 env、保存 VM、生成注册字符串和注册入口，没有调用 WASM 装载器或执行 Java 业务初始化；后续业务由 `t.a(command,args)` 触发。

字符串工厂也已定位，原始 ELF 探针直接得到明文，无需假定外部解密 key：

| 生成函数 | 结果 | 分配大小 | 缓存 guard / 指针 | 字符串变换函数 |
|---|---|---|---|---|
| `0x1B99EC` | `com/xingin/tiny/internal/t` | 27 B | `0x8D2F00 / 0x8D2F08` | `0x167EBC` |
| `0x1B9980` | `a` | 2 B | `0x8D2EE0 / 0x8D2EE8` | `0x16C080` |
| `0x1B9904` | `(I[Ljava/lang/Object;)Ljava/lang/Object;` | 41 B | `0x8D2EF0 / 0x8D2EF8` | `0x1B8E74` |

其中 `0x5F69F4` 是字节复制 helper，不能把一次调用它本身解释为解密。

### 2.3 Java 调用链、native 命令与 Java 命令的区别

Java 加载路径为 `rjc.f.f(Context)` → `bd.b.a(context,"tiny")` → `k3.a(SystemClock.uptimeMillis())` → `t.a(1522987708, Long)`。这是 OnLoad 完成之后发起的 native 业务调用。

`k3.b(int,Object...)` 与 `k3.a(Object...)` 等包装方法调用 **native `t.a`**；但 `k3.a(int,Object...)` 调用的是 **普通 Java `t.b(int,Object...)`**。后者 DEX flags=`0x89`、code offset=`0x282A30`，不是 native，单类反编译可见 72 个 switch case。因此，72 个 Java 命令不是 72 个注册项，也不能把所有 k3 调用都算作 native 调用。

`t.b` 包含 Java 反射、Android 服务和数据转换等分支；例如 `2066613347` 到 `t.g()` 取缓存字符串，`323605293` 设置 Java 回调。native 是否以及通过哪条路径反调 `t.b`，本次尚未完成证据闭环。`com.xingin.tiny.daemon.d.a` 是另一类中的 native 声明，不是此次 libtiny OnLoad 注册的目标，不能混为同一入口。

native `0x186B28` 的 FDE 到 `0x1B67F8`，跨度约 `0x2FCD0`，是一整个大型混淆分发函数。入口把 `W2` 存入 `[X19+0xA4]`，随后出现 61 处读取该字段的比较，其中 **31 处为命令等值比较**。完整地址/常量见 [command_comparisons.json](../artifacts/emu_out/jni_audit/command_comparisons.json)。以下仅说明 Java 参数流及 native 比较锚点，不代表每个业务算法已经恢复：

| command（十进制） | native CMP 地址 | Java 包装层可确认的参数/用途 |
|---|---|---|
| `1522987708` | `0x1ABCD4` | 一个 Long，加载后传入 uptimeMillis |
| `-1350660225` | `0x199548` | 从 `rjc.c` 配置对象展开 18 个参数 |
| `98859282` | `0x18CDD0` | 请求 method/host/path/query/body，Java 按 Map 接收返回值 |
| `-581824646` | `0x187CC8` | 无参数，Java 按 Boolean 接收返回值 |
| `-513145745` | `0x192BC8` | 一个 Boolean |
| `-1232114103` | `0x1B1938` | byte[] 输入，Java 按 byte[] 接收返回值 |
| `1581697557` | `0x1A1D3C` | byte[] 输入，Java 按 byte[] 接收返回值 |
| `1192408171` | `0x1AF68C` | Boolean 和 Base64 解码后的 byte[] |

native 内 `0x1AF184..0x1AF490` 还能看到 Integer/Long/Float/Boolean/Double 的 FindClass、NewGlobalRef、拆箱实例方法和 valueOf 静态方法缓存。五个 valueOf 的 GetStaticMethodID 调用点依次为 `0x1AF1F4/0x1AF294/0x1AF334/0x1AF3D4/0x1AF474`。这是参数转换所需的 Java 类型缓存，既不是第二次 RegisterNatives，也不是调用 t.b 的证据。其具体命令触发条件仍待追踪。

### 2.4 验证与复现边界

运行 `python3 artifacts/scripts/probe_tiny_jni.py`，输出 [onload_probe.json](../artifacts/emu_out/jni_audit/onload_probe.json)：成功、GetEnv=-2、FindClass=NULL、RegisterNatives=-1 四组均正常返回，结果分别为 `0x10006/-1/-1/-1`；GetEnv 失败不再查类/注册，查类失败不再注册。失败组在成功组之后复用模拟进程，字符串缓存已初始化。另运行 `python3 artifacts/scripts/audit_tiny_jni_dex.py` 可复查 DEX 声明。

探针只为 JavaVM/JNIEnv 和系统依赖提供模拟服务，**没有修改原始 native 指令**；实际原始 ELF SHA-256 记录在 JSON 中。init_array 模拟的 89 项有 88 项返回，且 JNI 服务并非完整 ART，因此这些证据验证的是 OnLoad 控制流、注册参数及错误传播，不代表真机业务初始化已完整跑通。未知 command=0 的独立探针返回 NULL 且无 JNI 调用；少数业务命令在缺少 Java 对象/方法缓存时停止，未据此推导业务结果。

后续继续点是以已确认的 `t.a(command,args)` 为边界恢复具体业务分支，并追踪 Java 类型缓存及反向回调的初始化。不能再把“找到注册类/签名”列为待办。

## 3. 保护与混淆形态

- 导出表仅 2 个: `JNI_OnLoad@0x1b67f8`、`start@0x14fac8`；JNI 全部动态注册
- 67,303 个函数，仅 438 个有符号名（且几乎全是 PLT 桩）——业务函数 0 命名
- 原版 `JNI_OnLoad` 反编译只剩 `BR X9`。现已恢复地址表/偏移运算、多目标条件分派和共享中转块；不能把全库统一认定为普通编译器尾跳。最终数据库覆盖 63,343/69,563 处 BR，并按 4,594 个有效 FDE 重建函数范围，见 [修复结果与验证](04-indirect-jump-patching.md)。
- 运行时字符串解密：rodata 无 `x-mini`、`com/xingin` 等明文；但 JNI 类名（`android/hardware/SensorManager` 等）与 JSON 库错误文本是明文
- .init_array 88 个构造函数（0x153840~0x16642c）
- **反调试（用户实证，2026-11-25）**：Sentry 性能监控风格检测——利用调试信号暂停时长作为反调试判定（调试器暂停会拉长信号间隔从而暴露）；老版本另有 ptrace 反调试。9.54.0 的 frida 检测主载体是 libmsaoaidsec（§7.2），Sentry 门为独立一层。

## 4. WASM 运行时指纹（来源判定已更新）

| 证据 | 地址 |
|---|---|
| `__wasm_call_ctors` | 0x10d7ab |
| `wasi_snapshot_preview1` / `wasi_unstable` | 0x10ec6e / 0x10f051 |
| Emscripten 符号: `STACKTOP, STACK_MAX, DYNAMICTOP_PTR, tempDoublePtr, __memory_base, __table_base, __heap_base, __data_end, ABORT` | 0x10d5e5~0x10fa7e |
| WASM 错误文本: `out of bounds memory access`, `unexpected end of sec. or func.`, `indirect call type mismatch`, `unsupported opcode` 等 | 0x10d053 等 |
| `env.abort(%i)` / `env.exit(%i)` / `env.nullFunc_X(%i)` / `env.abortStackOverflow(%i)` | 0x10f076 等 |
| `vmp.m` 在已检查调用处是函数调用名，不能据此定义为模块名；`bc invalid_0001/0002` 分别对应 magic/version 校验失败 | 0x10f1d0, 0x10fcb5 |

**扫描无 `\0asm` 不能证明模块不在文件里或必然加密**：当前解析器要求 `\0ELF`。依赖模块由 reader 回调按需提供，实际载荷来源待抓取真实 buffer。定制格式及原始 ELF 实验见 docs/03 §5。

### 4.1 模块加载器 sub_810F7C

`sub_810F7C(ctx, parent_module, name, error_buf, error_buf_size)`:
- ctx[3] → vtable `{reader(name,&buf,&size), free(buf,size)}` —— 模块字节来源
- 查已加载模块表(mod_table+240) → 循环依赖检测（`found circular dependency on %s`）→ reader 读字节 → `sub_78F854` 分配模块并调用 `sub_80AE70` 解析（实例化另走 `sub_812FDC`） → `sub_77AF80` 注册
- 错误码: error_6000~6006（mod load）、`mod inst failed: %s`(0x8273e8/0x827ca0)、error_6004(分配失败)

## 5. 宿主 wrapper API 表（核心成果，80 项）

位置 `.data` 0x8a7c78~0x8a8658，32 字节/项 `{名字, 实现函数, 签名DSL, NULL}`。
签名 DSL：`$`=JNI对象/引用 `[推测]`、`*`=指针/缓冲、`i/I`=int、`f/F`=float、`~`=不定长 `[未验证]`、返回 `i/f/F` 或无返回。

数学/环境绑定（即 0x78a2xx 一族 NULL 检查函数）:
`fmax(FF)F@0x78a20c, fmin(FF)F@0x78a288, sqrt(F)F@0x78a304, exp(F)F@0x78a380, tanh(F)F@0x78a3fc, fabs(F)F@0x78a478, puts($)i@0x78a4f4`

业务能力 vc_1~vc_74（全部 74 项，按地址排序）:

| 名字 | 实现 | 签名 | 名字 | 实现 | 签名 |
|---|---|---|---|---|---|
| vc_7 | 0x78a150 | ($)i | vc_36 | 0x78a564 | (\*\*~)i |
| vc_73 | 0x78a1b8 | (i\*)i | vc_37 | 0x78a614 | (\*\*~)i |
| vc_42 | 0x78a52c | (i)i | vc_38 | 0x78a710 | (\*\*~)i |
| vc_39 | 0x78a7f0 | (\*ii)i | vc_55 | 0x78acc4 | (\*\*~)i |
| vc_48 | 0x78a8c4 | ($i)i | vc_56 | 0x78ad94 | (\*\*~)i |
| vc_49 | 0x78aa50 | ($$)i | vc_34 | 0x78ae60 | (i)i |
| vc_50 | 0x78aab8 | (\*$)i | vc_12 | 0x78aec0 | (ii)i |
| vc_53 | 0x78ac14 | ($)i | vc_52 | 0x78af48 | ($)i |
| vc_4 | 0x78b060 | ($)i | vc_18 | 0x78b178 | (\*) |
| vc_9 | 0x78b20c | ($)i | vc_8 | 0x78b2c8 | ($)f |
| vc_15 | 0x78b308 | (i) | vc_61 | 0x78b380 | ($\*i)i |
| vc_62 | 0x78b47c | ($\*i)I | vc_60 | 0x78b580 | ($\*)f |
| vc_59 | 0x78b68c | ($\*)F | vc_63 | 0x78b788 | ($\*i)i |
| vc_35 | 0x78b884 | (\*ii)i | vc_54 | 0x78b9e0 | ($$i) |
| vc_57 | 0x78ba50 | ($$)i | vc_51 | 0x78bab4 | ($$)i |
| vc_58 | 0x78bb18 | ($$)i | vc_28 | 0x78bb94 | (i)i |
| vc_23 | 0x78bbd4 | (i)i | vc_27 | 0x78bc18 | (i)i |
| vc_25 | 0x78bc64 | (i)i | vc_26 | 0x78bca4 | (i)i |
| vc_24 | 0x78bce4 | (i)i | vc_29 | 0x78bd24 | (i)i |
| vc_64 | 0x78bd78 | (i)i | vc_65 | 0x78bdbc | (i)i |
| vc_22 | 0x78be04 | (i)i | vc_46 | 0x78be58 | (i) |
| vc_19 | 0x78be9c | ()i | vc_30 | 0x78bee8 | (i)i |
| vc_31 | 0x78bf28 | (i)i | vc_10 | 0x78bf60 | (iii)i |
| vc_11 | 0x78bfb4 | (iii)i | vc_32 | 0x78c008 | (i) |
| vc_33 | 0x78c04c | ()i | vc_14 | 0x78c098 | (\*\*~)i |
| vc_5 | 0x78c18c | (i) | vc_6 | 0x78c204 | (i) |
| vc_41 | 0x78c27c | (i) | vc_1 | 0x78c2f4 | (i)i |
| vc_2 | 0x78c354 | (\*) | vc_3 | 0x78c388 | (\*\*i) |
| vc_17 | 0x78c404 | (f)f | vc_16 | 0x78c43c | (f)f |
| vc_45 | 0x78c474 | ()i | vc_68 | 0x78c4ac | ()i |
| vc_47 | 0x78c4e4 | (i) | vc_67 | 0x78c520 | ()i |
| vc_20 | 0x78c564 | ()I | vc_21 | 0x78c5e8 | ()I |
| vc_66 | 0x78c638 | ()i | vc_71 | 0x78c674 | ($)I |
| vc_72 | 0x78c6f8 | ($I) | vc_69 | 0x78c72c | ()i |
| vc_70 | 0x78c764 | (ii)i | vc_13 | 0x78c888 | (i\*)i |
| vc_40 | 0x78c8dc | (\*\*)i | vc_43 | 0x78c93c | ($i)i |
| vc_74 | 0x78c974 | ($$i$) | | | |

该表提供可按名称链接的宿主函数。真实模块的 import 列表及其与 x-mini 生成逻辑的关系仍须核对，不能据此宣称全部能力已穷尽。

## 6. 设备指纹采集面（vc_* 内部使用的明文 JNI 面）

- **网络/WiFi**: `getBSSID, getSSID, getMacAddress, getConnectionInfo, getScanResults, getConfiguredNetworks, isWifiEnabled, getDhcpInfo, getWifiState, getIpAddress`
- **传感器**: `getSensorList` (android/hardware/SensorManager)
- **硬件/系统**: `__system_property_get/find/find_nth/foreach`（imports）、`ro.miui.ui.version.name, ro.build.version.emui, ro.build.version.opporom, ro.vivo.os.version, ro.smartisan.version`
- **DRM 设备ID**: `AMediaDrm_createByUUID/getPropertyByteArray/getPropertyString`（imports）+ `deviceUniqueId`
- **行为采集**: `AMotionEvent_get*` 全套 11 个（imports）——触摸事件流
- **Binder 直调**: `Parcel.writeInterfaceToken/enforceInterface/unmarshall/writeStrongBinder...`——绕过 SDK 直接 binder 获取设备信息 `[推测]`
- **GPU**: `eglGetDisplay/Initialize/CreateContext/ChooseConfig`, `glGetString/glGetIntegerv/glGetError`
- **存储/包信息**: `getSharedPreferences, versionCode/versionName, firstInstallTime, lastUpdateTime, sourceDir, nativeLibraryDir, dataDir`
- **Settings**: `Settings$Secure / Settings$Global / Settings$System`
- **Root 检测**: `/system/bin/su, /system/xbin/su, /system/xbin/daemonsu`, `isUserAMonkey`

## 7. 网络行为

- `tiny_fn_2D43D8` 启动时构造 **9 个** `https://as.<host>/<path>` 端点，存入 .data 全局（`xmmword_8D2CE8/8D2CF8/8D2D18/8D2D28/8D2D48/8D2D58/8D2D78/8D2D88/8D2DA8`）；host 来自 `xmmword_8D2CD0`，9 个 path 来自 `qword_8D2BB8~BF8` —— 9 个 path 已由 Unicorn init 模拟全量解密（见 docs/03 §2.2，dvf 设备验证族）
- **host 域名串来源已定位（2026-11-25，静态证据，见 §7.1）**：由 Java 层经 JNI 以 jstring 传入，`set_domain` 写入全局，并非硬编码

### 7.1 域名配置馈送链（JNI 命令处理链，全静态证据）

**勘误（2026-11-25）**：此前把 `0x187C54`、`0x1ACB80` 称作"init_array 延续块"是错的——init_array 范围为 `0x153840~0x16642c`，而 `sub_186B28`（注册的 native 函数本体）函数体范围 `0x186B28~0x1B67F8`（IDA size 0x2FCD0，紧接 JNI_OnLoad），`0x187C54`、`0x1ACB80`、`sub_19797C`、`loc_1A4D74` 全部落在这个区间内（xrefs_to 0x19797C → 0x1A4D78/0x1A4D84，属于 sub_186B28）。它们是 JNI 分发器被 OLLVM flatten 后的**状态块**，域名馈送发生在**命令处理期**而非加载期。Unicorn 探针旁证：以 cmd `0xDD520F7A` 调用 0x186B28，执行轨迹穿过 `0x187bf0`/`0x187cb8`（jni_audit/native_entry_probe.json）。早期"模拟失败"是因为离线 init 没有分发器上下文（ctx/命令参数），并非 init_array 补跑问题。

完整链路（地址均在修复库 artifacts/libtiny_fixed.elf.i64 可复核）：

| # | 环节 | 地址/函数 | 证据 |
|---|---|---|---|
| 1 | JNI 收域名 jstring → std::string | `sub_19797C`（0x74B 真实函数） | env vtable `#1352`=GetStringUTFChars(idx169)、`#1360`=ReleaseStringUTFChars(idx170)；jstring 句柄指针存 `ctx+0x3C80`（→ `&ctx+0x4218` jstring 槽），产出 std::string 存 `ctx+0x4200`（24B 槽） |
| 2 | 写入全局 + 重建端点 | `tiny_fn_1B9B80` = `set_domain(bank, std::string*)`（完全可读，未 flatten） | W0 bit0=bank → `byte_8D2F10`（选默认路径模板组 `unk_8D2F11`/`unk_8D2F1A`）；move 语义赋值（`STRH WZR,[X20]` 清空源）进全局 `xmmword_8D2C90`；随后循环 9 次（`CMP X24,#9`，步长 0x30/0x28）重建已请求端点缓存；调用点 `0x197b3c`（bank 字节 `ctx+0x3C6E`） |
| 3 | 处理器注册（分发 plumbing） | `loc_1A4D74` | `ctx+0x40` = 编码指针 → `sub_19797C`；`ctx+0x3C80` = `&ctx[0x4218]`；上游 thunk `sub_91A480` |
| 4 | 分发器状态块读 ctx → 全局（命令处理期） | `loc_187C54` | `LDR X8,[X19,#0x1458]`（指向 std::string 的指针）→ `Q0=[X8]`, `X9=[X8+0x10]` → `STR Q0,[0x8D2CD0]`, `STR X9,[0x8D2CE0]`，`STRB WZR,[X8]` 清源 = libc++ std::string move-assign |
| 5 | URL 解析器（消费方） | `tiny_fn_2D3A80(api_id)` | api_id 0..8；懒加载 18 条默认路径模板（`tiny_fn_2D0E0C`~`2D0598` 两 bank）；域名键插入去重 hash set；配置就绪（`byte_8EA468`）时经 `tiny_fn_150D2C` 异步调度 `tiny_fn_2D43D8` 重建；返回 `xmmword_8D2CE8+24*api_id` 或默认模板 |
| 6 | 端点构造器 | `tiny_fn_2D43D8` | 9 × `operator+("https://as.", domain, "/", path_i)`；path 懒解密自加密字符串池（如 `tiny_fn_153CA4` → `tiny_fn_186AAC(&off_8D2000)`） |
| 7 | job 装参/分发（JNI 入口 plumbing） | `loc_4C6E58..4C6E64` | 对象指针来自 `qword_8DC850`（不能仅据此当成 JNIEnv*；`tiny_fn_157654` 是带 guard 的初始化函数，将 `qword_8D4068` 写入此全局，不是通过 X0 返回对象的 getter）；arg0=`[ctx+0x45E8]`、arg1=`[ctx+0x45E4]` → `tiny_fn_496274` → 编码指针转发（`off_87DEA0`+delta, `&qword_8DC8F0`） |

**结论**：`as.*` 域名不是硬编码——Java 层把域名以 jstring 传入运行时注册的 native 方法，native 侧经 `sub_19797C`→`set_domain` 写入全局 std::string，分发器状态块 `loc_187C54` 在命令处理期把它从 ctx 搬进全局，最终拼出 9 个上报端点。JNI 注册项现已由原始 ELF 探针恢复：`com/xingin/tiny/internal/t.a(int,Object[]) → 0x186B28`，见 §2.1；具体哪个 command 完成上述域名馈送仍需单独对应，不能用注册结果替代业务参数溯源。

**命令 ID 空间对照**（jni_audit/command_comparisons.json + dex_bridge.json）：native 分发器记录了约 20 个稀疏比较常量（`0xDD520F7A, 0x3D94D519, 0xB68F6E49, 0xD6FA5FB3, 0xBC10ED8F, 0x823AE6A8, 0xE16A046F, 0x5E47912, 0xAA9875E3, 0x6A727B85, 0x60EB1F94, 0x84D3C228, 0x51299330, 0xE3587B55, 0xB9C24427, …`）；Java 侧同类 `b(int,Object[])` 分发器（TinyBridge.java，classes11.dex @0x282a30）有 72 个 case ID，两者同处一个稀疏 ID 空间。注意主 APK 的 classes11.dex 才是桥类宿主，隐藏 daemon dex（§7.1 末）是另一套接口。

**另一个 daemon 侧接口（不是本库 OnLoad 的注册目标）**（daemon dex `assets/fd2x1e4e2x3f1v2b1s.dex`）：`com.xingin.tiny.daemon.d` 单一 native 桥 `a(int cmd, Object...)`，`b(String)` = `a(2, str)`；服务类 `e`（socketpair 流 + Context/PackageManager/签名收集）；SoLoadProxy 同时加载 `tiny` 与 `tinyd`；libtiny 初始化期解密出 `com/xingin/tiny/daemon/e` ×5。

### 7.2 运行期验证（Pixel 4 实测，2026-11-25，frida + libmsaoaidsec 双路径封禁）

前置：libmsaoaidsec.so（MSA OAID SDK 安全组件，9.54.0 中 695,304 B）有**两条加载路径**：APK lib 目录直载，以及运行时复制到 `/data/data/com.xingin.xhs/app_lib/libmsaoaidsec.so.<versionCode>` 再 dlopen。两处均 `chmod 000`（app_lib 份另加 `chattr +i` 防属主回写）后，新进程 maps 中 msaoaidsec 命中数 = 0，frida attach + 全量钩子下应用存活 75s+（封禁前 10~15s 内自杀 `exit(0)`；该库解密串束含 riru/magisk/zigisk/xposed/`/proc/self/maps`，扫 memfd frida-agent 命名）。

**命令 0x84D3C228 = 域馈送命令（实测定罪）**：Java 侧 `rjc.f.g(boolean,String)` → `k3.b(-2066496984, z, str)` → `t.a` → 分发器 0x186B28 → `0x197b3c` → `set_domain(bank, str)`。运行期直接调 `t.a(-2066496984, false, "edith.xiaohongshu.com")`，**set_domain 当帧命中**（bank=0），全局 `xmmword_8D2C90` 换为该串、`byte_8D2F10` 1→0、`off_859720` 由 bank1 表(0x8D2F11) 切到 bank0 表(0x8D2F1A)。

**set_domain 的"domain"实为区域码**：自然初始状态（attach 于启动后 2.5s，init 期已设置）`xmmword_8D2C90="CN"`、`bank=1`。即该通道选区域/端点启用表（bank0 flags 运行期 [0×9]→[1,0,1,0,0,0,0,0,0]→[1,0,1,0,1,0,0,0,0] 逐个激活），**业务主机名不在其中**——as/edith.xiaohongshu.com 按请求经 0x5E47912 参数传入。§7.1 行 4 的 `0x8D2CD0`（端点 host 全局，`loc_187C54` 状态块写入）与 0x8D2C90 是**两个不同全局**，会话窗口内 0x8D2CD0 保持空——服务端域名轮换未下发，对应命令待抓。

**运行期命令目录**（75s 自然流量 + marker 实验，日志 artifacts/runtime/tiny_r18.log；r19 补全版含 byte[] 十六进制 dump，见 tiny_r19.log）：

| cmd | Java 入口 | 语义（实测 args→ret） |
|---|---|---|
| `0x5E47912` (98859282) | `rjc.f.i` | x-mini 签名：`[method, host, path, query, body[]]` → `HashMap{x-mini-gid, x-mini-s1,…}`（edith/as 主机实测） |
| `0x41262F2` (68313842) | `rjc.f.h` | 证书主体馈送（SSL pin 输入）：`"CN=*.xiaohongshu.com, O=行吟信息科技…"` / `"unknown"` → null |
| `0x84D3C228` (-2066496984) | `rjc.f.g` | **区域/端点表馈送 → set_domain(bank, region)**（marker 实证） |
| `0x748C31A4` (1955344804) | `t.b` case | native→Java token 馈送：自然 payload=`7f4ec9786bf154c4b968aab00f1a0c14720c934947359d117747b47b`（61-hex 设备指纹 token）→ `t.a(String)` 存 `t.f165444f` + `rjc.f$b.a` 回调 |
| `0x1349D32D` (323605293) | `k3.a(rjc.f$b)` | 回调注册 plumbing（native 借 t.b 收 Java 回调对象） |
| `0xD1B19F11` | — | 周期上报：`[Long=473525174578, byte[], byte[]]` → null（约 5s 一次） |
| `0xE3587B55` | — | **传感器上报**（z6 数据源）：`[Long, HashMap{int→Object[]}，Long]`，见 §7.3 |
| `0xD9E59606` | — | 时序表：`[Integer 1|2]` → `HashMap{tag→epochMillis}` |
| `0x5C6E3C41` / `0xB0A8DD2C` / `0x7B2E0463` | — | 零参查询 / `[Long]` / `[]`（采集管线触发族） |
| `0xAF7E8F7F` (-1350660225) | `k3.a(rjc.c)` | 19 参配置馈送（`rjc.c` 首两字段 f383988a/f383989b 为 String；会话内未自然触发） |

**native→Java 反向通道**：`t.b(int,Object...)` 是 JNI 反向分发器（本轮才钩到），native 用它做整套 Java 反射：`0x3F0AAE1B` findClass、`0x654C7585` getStaticField、`0xB8DFB65E` callMethod（枚举 WifiInfo/DhcpInfo/LinkProperties/VMDebug/ServiceManager/LocationManager/Thread/Throwable；含 `isDebuggingEnabled`/`isDebuggerConnected` 反调试探询）。

**Java 侧桥结构**（jadx classes11.dex）：`t.a(String)` 为纯 Java（存 `f165444f` → 转发 `f165446h`）；`t.b` ≈70 case PatchProxy 前置分发器；`k3` = 双向包装（`k3.b`→t.a、`k3.a(int,..)`→t.b）。
- imports 含 `socket/gethostbyname/inet_ntop/setsockopt`、`deflate`（上报数据压缩）
- HTTP 头字段 `xy-common-params / shield / xy-platform-info / x-mini-*`（Java 侧 gua/x.java）

### 7.3 设备信息采集清单（静态 §6 + 运行期反射轨迹合并）

字段级更新见 [采集位置与已观察字段](tiny-data-collection.md)：目前在不同采集样本中去重观察到 142 个完整 x 字段。下文接口/字符串清单不等于每项都已成功采集或上传；以新文档区分 JSON 实值、运行期调用与静态能力。

采集走**两条通道**：

**A. native 直连 JNI（§6 vc_* 面）**：SensorManager 注册、WiFi（getBSSID/getSSID/getMacAddress）、系统属性 `ro.miui/emui/opporom/vivo/smartartisan`、MediaDrm deviceUniqueId、AMotionEvent 11 函数、binder 直调、GPU egl/gl、存储与包信息、Settings.Secure、root 检测（/system/bin/su 等）。

**B. native→Java 反射引擎（t.b 反向通道，运行期频率来自 tiny_r19.log，75s 自然流量）**：

| cmd | 频次 | t.java case | 语义 |
|---|---|---|---|
| 0xB8DFB65E | 34× | -1193298338 | 反射 callMethod |
| 0x3F0AAE1B | 32× | 1057664539 | findClass |
| 0xDE84C8DA | 22× | -561723174 | Context 获取 |
| 0x7B2E0463 | 18× | 2066613347 | t.g() token 查询 |
| 0x654C7585 | 12× | 1699509637 | getStaticField |
| 0xA952D4F7 | 9× | -1454189321 | n3.d 查询 |
| 0x1BA47B10 | 9× | 463764240 | loadClass |
| 0x2FB281BD / 0x26D6E976 | 7×+7× | 800227773 / 651618678 | b2/d0 字段 |
| 0xA2321F58 | 4× | -1573773480 | HTTP 执行（见 §7.4） |
| 0xD8703A35 | 3× | -663733707 | rjc.f.c().h |
| 0x89FBA61C | 3× | -1979996644 | BiometricManager.canAuthenticate(33023) |
| 0x9A6C3AE7 | 2× | -1704183065 | SDK 回调 |
| 0x9C28A726 | 1× | -1675057370 | t.c() 相机 JSON |
| 其余 15 个 | 各1× | 见 t.java | n3.c/b/f、u6.f/g/h、l4 类装载/字段枚举、h0 构造、z6 启动、i.a(Context)、d3.a(j())、g8.a 等 |

反射轨迹暴露的**具体采集目标**（r19 日志原文）：
- **WiFi 细节**：`WifiInfo.getFrequency/getHiddenSSID/getCurrentSecurityType/isRestricted`、`DhcpInfo.leaseDuration`
- **网络栈**：`LinkProperties.mHttpProxy/mIfaceName/getRoutes`、`RouteInfo`
- **调试/环境探询（反调试输入）**：`VMDebug.isDebuggingEnabled/isDebuggerConnected/getInstancesOfClasses`、`Debug.isDebuggerConnected`
- **binder 内部**：`ServiceManager.sCache/getIServiceManager/checkService`、`BinderProxy`、`IPackageManager$Stub$Proxy.getPackagesForUid`、`Parcelable$Creator.createFromParcel`
- **位置**：`LocationManager.mService` → `ILocationManager.getProviderProperties`、`isProviderEnabled/getProviders/getLastKnownLocation`
- **运行时完整性**：`Thread.currentThread/getStackTrace/uncaughtException(Pre)Handler/dispatchUncaughtException`、`Throwable.nativeFillInStackTrace/nativeGetStackTrace`、`VMStack.getThreadStackTrace`、`StackTraceElement.declaringClass/methodName`、`DexCache.location`（栈/Dex 内省——hook 与模拟检测的经典输入面）
- **OEM 探测**：`SemDesktopModeManager`、`SemFloatingFeature`（三星）、`miui.hardware.display.DisplayFeatureManager`
- **设备 feature 列表**：`FeatureInfo.name`

**传感器管线 z6**（0xE3587B55 的数据源，jadx z6.java + case 364707737）：native 经 `z6.a(maxSamples, minIntervalMs, flushFactor, ts0, ts1)` 配置启动；采集类型表 `f165688h`（首元素 1/6 条件赋值，其余 {6,9,5,2}；对应加速度/气压/重力/光照/磁场，其中 6 是气压，不是陀螺仪）；每类型一个 bucket（容量 f165691k、最小间隔 f165692l），20s 等待循环冲刷 → `HashMap{type→Object[]}` → `k3.a → 0xE3587B55`。r19 实测键 {1,2,6,9}。

**值变化追踪器**（edith `/api/sns/v1/system_service/device_params_info` POST 明文 body，r19 实测）：`device_info_json={"VO_0":{"cur_time":-1,"cur_value":null,"last_time":1795609152263,"last_value":null,…}}` —— 按字段 VO_N 记录上次采集时间/值，仅上报变化，明文 URL 编码（未被 envelope 加密的例外）。

### 7.4 上报接口细节分析

**1) 9 个 as.* 端点 vs 实测流量**（路径全量解密见 docs/03 §2.2）：

| 端点 | 实测 | body |
|---|---|---|
| `/api/v1/profile/android` | ✅ as.xiaohongshu.com，27,498 B | `{"a":"ECFAAF01","c":47,"d":"<base64url>"}` |
| `/api/v1/prb/android` | ✅ 同上，2,504 B | 同构 envelope，c=52 |
| `/api/v1/evd/upload` | 队列机制确认（a3，cmd 0x823AE6A8） | 未观测到自然流量 |
| cfg / register / dvf(gch/vat/vav/vab) | ❌ 会话窗口未触发 | — |

**2) 加密 envelope 结构**（profile/prb 实测解出）：`a` = 魔数/版本 `"ECFAAF01"`（与 x-mini-mua 内层一致）；`c` = 单调递增计数器（每次请求 +1，跨接口共享）；`d` = 加密指纹载荷（27KB profile / 2.5KB prb，opaque base64url，解密需逆向 native 密钥编排——未完成）。

**3) pull_ramos**（edith `/api/sns/v1/paddles/pull_ramos`，POST，293 B）：`i` 是 AES/Base64 编码的 JSON `{x1=进程名}`，`x` 是 AES/Base64 编码的 RSA 公钥；旧“会话 ID”解释撤销。该请求属于 `__p__` Lua 任务调度器。本次从未登录的设备返回 `code=-100,data={}`，没有二阶段任务；不影响另一条 `__c__` CDN Lua 下发。详见 docs/03 §6。

**4) 周期上报 0xD1B19F11**：`[Long=473456620564(会话内恒定), byte[] 1~39B 高熵 blob, byte[] 2B tag]`；95s 内 203 次，30 条突发 = 队列冲刷（a3 File 队列 Timer）。blob 加密，tag 疑似校验。单条短 blob + 常量 Long 提示这是逐条事件的轻量上行。

**5) x-mini 头四件套**（0x5E47912 返回，全部实测）：
- `x-mini-gid`：本窗口为 56-hex（`7f4ecb8f…`，跨请求不变）；后续确认来源是 register 响应 `data.g`，经 `x8[包名]` 缓存恢复，签名时复制全局值。不是已证明永久恒定的设备标识，详见 [来源与缓存链路](x-mini-gid-source.md)。
- `x-mini-s1`：base64，头部 2 字节呈 `ACc→ACY→ACg→…→ADs` 递增（编码后的序号/时间），其余为密文
- `x-mini-sig`：64-hex（SHA-256 族摘要）
- `x-mini-mua`：完整格式为 `Base64URL(元数据JSON).Base64URL(AES-CBC(PKCS#7(zlib(采集JSON)))).`。`k` 是 X25519 公钥，`s` 是 64 字节会话随机值；共享值直接切分为 AES key/IV。原始 1877 字符输出已由纯 Python 逐字节复现，见 [mua 分层还原](x-mini-mua-layers.md)。
- 输入：`[method, host, path, query, body[]]` —— 全量请求参数参与签名

**6) 传输层**：native 不自建 HTTP——把完整请求（method/host/path/query/body）经 t.b `0xA2321F58` 交给 Java `y1.a` 执行器；r19 捕获的全部出口 URL：edith（thoth/decision/result、badge/clear_v2、cold_start_config、get_server_racing_result、redconfig/dynamic/rule/execute/batch、celestial/connect/config、device_params_info、paddles/pull_ramos、privacy/lang_setting）、as（profile/android、prb/android）、fe.xiaohongshu.com（feresource/v1/preload）、**cgljdhvyzxm.xhscdn.com `/c/aa9175f….enc?sign=…&t=…`** —— **已抓取并确认为 Lua 默认探针**：288 B AES-CBC 密文 → 281 B 私有 Lua 字节码，由 `__c__` 加载，包含包名、时间与固定状态标记。它不是 WASM 容器来源，旧候选判断撤销；证据见 docs/03 §6.6。

**7) daemon 旁路**：`assets/fd2x1e4e2x3f1v2b1s.dex` 的 `com.xingin.tiny.daemon.d.a(int,Object[])`（`b(String)`=a(2,str)）+ 服务类 e（socketpair 流 + Context/PackageManager/签名收集）——独立于主进程 t.a 的第二条上报通道，未实测。

## 8. 关键常量

| 常量 | 地址 | 备注 |
|---|---|---|
| `d12c35228759...ca7b55`（288 hex chars = 144 字节） | 0x10d92a | 无直接 xref（运算寻址）`[推测]` 内嵌密钥/公钥材料 |
| Base64 标准字母表 | 0x120160 | 被 0x85146c 引用 |
| `2.10.5` | 0x10dee9 | libtiny 自身版本，引用于 0x259e04 |
| `10001` | 0x10fdc5 | `[推测]` RSA 公钥指数，未验证 |
| nlohmann::json 错误文本族 | 0x10f9d7 起 | JSON 为配置/数据交换格式 |
| 高熵 blob 区 | .rodata 0x11299a~0x11bd6d、.data 0x8b0df8~0x8d1484 | `[推测]` 加密 WASM 模块/密钥表 |

## 9. 已知 / 未知 / 下一步

**已知**: WAMR 派生架构及定制容器（原始 ELF 探针，见 docs/03）、wrapper API 全表（§5）、设备采集面（§6）、as.* 端点构造机制、模块加载机制、混淆形态；JNI_OnLoad 成功/失败控制流、唯一注册项及原始 DEX 声明（§2）。

**后续状态更新**：x-mini-sig、s1、mua 的客户端计算与封包已分别实现并对拍，gid 的服务端下发与缓存路径已确认；参见对应分层文档。仍需继续的是 mua 采集字段逐项语义、独立 envelope/事件上报的覆盖验证、`0x8D2CD0` 端点 host 更新命令、dvf/evd 自然流量与 `0xD1B19F11` 常量/tag 语义。定制模块 reader 与 VM 的后续结论以 [VM 结构文档](08-libtiny-vm-structure.md) 为准，不能继续把这里的早期未确认项当作当前状态。

**下一步**（按成本排序）:
1. 静态逆向 0x5E47912 / envelope 加密的 native 实现（从 t.a 分支进，目标是恢复 `d`/s1/sig 算法与密钥编排——拿到即可伪造/重放上报）
2. 在 reader 调用点 `0x8111A4` 及顶层加载入口 `0x78F854` 抓真实 WASM 模块 buffer；已确认的 aa9175… `.enc` 属于 Lua，不再列为此处候选
3. 长窗口挂机抓 dvf/evd 自然流量与 `0x8D2CD0` host 轮换；抓 0xD1B19F11 队列落盘文件（a3 File 队列）对照 blob
4. 反编译 74 个 vc_* 函数建立能力-语义映射表（每个都是小 wrapper，半天可过完）
