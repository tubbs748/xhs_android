# libtiny 数据采集位置与已观察字段

## 当前可以确认的范围

采集在客户端执行，分为 native 直接读取、JNI/Java 获取 Android 数据，以及异步回调/缓存。注册接口上传的 22 字段只是一个具体采集子集；不等于 SDK 的全部采集范围，也不等于这些数据全部由 Lua 生成。

对现有证据逐项去重：

| 证据 | 可完整读取的顶层 x 字段 | 边界 |
|---|---:|---|
| register 的加密前 JSON | 22 | 完整 1596 字节；与请求 d 的密文已逐字节对拍 |
| mua 的 B 段明文 | 96 | 完整 2217 字节；与真实 mua 已逐字节对拍 |
| profile 的明文前缀 | 66 | 只保存前 6000 字节，x227 的数组在中途截断；66 是截断前完整键值数 |
| 三者去重并集 | **142** | 跨不同运行窗口的已观察字段下限，不是一次请求必传 142 项 |

profile 前缀比 register 与 mua 的字段并集额外贡献 31 项。这里的 profile 证据是其请求构造现场的明文，未取得完整明文/密文，所以没有声称已对整个 profile 加密载荷完成对拍。

完整字段、原始值、出现在哪份样本见 [采集字段清单](../artifacts/emu_out/gid/glm_capture/collection-inventory.json)。字段数由 [inventory_tiny_collection.py](../artifacts/scripts/inventory_tiny_collection.py) 从原始样本计算，脚本不会补齐截断 JSON。

## 采集发生在哪里

### Native 汇总与直接读取

地址均为当前 libtiny.so 的模块相对偏移。

| 位置 | 作用 |
|---|---|
| `sub_2AF010` | register worker，调用采集器、序列化、封包，再进入网络包装 |
| `[0x1CCCCC,0x1CDADC)` | 基础采集/汇总：品牌、ABI、产品名，/data 与 /sdcard 容量等 |
| `[0x1CDADC,0x1D576C)` | 更广的采集结果汇总器：读取缓存、JNI 返回值和异步结果，并组装 x 字段 |
| `sub_2E89E8` / `sub_31BCE4` | 系统属性缓存查询与必要的 Java 回退，最终进入基础属性字段 |
| `sub_2E51CC` / `sub_2E536C` | 对 /data、/sdcard 做 statfs，提供总容量与可用容量数据 |
| `sub_2E9354` / `sub_2E9588` | 读取 /proc/sys/kernel/random/boot_id 与 /proc/sys/kernel/random/uuid |
| `sub_2E97A8` | 初始化包信息缓存，包含 APK 路径等字符串 |
| `sub_2E4174` | User-Agent 相关获取/缓存链 |
| `sub_1DF15C` 内的 `0x205C38` | 另一处调用基础采集器的 native 汇总路径；不能把基础采集器视为 register 独占 |
| `sub_1C03CC` | 公共上传封包器，读取会话参数、已有 gid，组装 e 等补充信息并生成 d |

要区分**组装字段的位置**与**首次获取值的位置**：不少 getter 受 once 标志保护，有的先启动异步工作，再在时间预算内等待结果。某字段出现在这次请求，不表示发送前才首次调用 Android API；同一值也可以被后续 profile 或 mua 重用。

本次 register worker 在 `0x2B0204` 调用基础采集器、`0x2B0228` 调用扩展汇总器，之后才序列化和发送。GLM 的时间线还观察到：

```text
JNI_OnLoad 返回
→ cfg 网络调用
→ sub_1CDADC，参数 1000
→ register 网络调用
→ sub_1CDADC，参数 2000
→ profile 网络调用
→ prb 网络调用
```

这是捕获窗口中的顺序，不能据此断言所有采集都发生在 JNI_OnLoad 内，也不能断言每次启动的所有线程严格按这个顺序运行。

### JNI 与 Java 获取 Android 数据

`sub_31EED4` 是 JNI 静态对象方法调用的可变参数包装：使用 JNIEnv 表偏移 `0x398`（920），对应 CallStaticObjectMethodV。具体调用目标仍由 class/method 参数决定；它不是“直接采集所有数据”的单一函数。

libtiny 的 Java 反向分发器为 `com.xingin.tiny.internal.t.b(int,Object...)`，恢复代码位于 [artifacts/jadx/t.java](../artifacts/jadx/t.java)。已核对的分支：

| 命令 | Java 分支 | 用途 |
|---|---|---|
| `0xDE84C8DA` | `return rjc.f.a()` | 取得应用 Context |
| `0x3F0AAE1B` | class 查询分支 | 获取目标 Class |
| `0xB8DFB65E` | `l4.a(...)` | 按类、方法名、参数进行反射调用 |
| `0x9A6C3AE7` | 配置对象中的回调 → `kud.j1.a()` | 向 SDK 使用方取得补充信息；公共封包器可见此命令，用于补充信息处理链 |
| `364707737` | `z6.f165689i.a(...)` | 配置并启动传感器采样管线 |

其中 `0x9A6C3AE7` 的回调可以为空，不是所有离线环境都能产生真实请求里的 e 对象。尚未完成 `kud.j1.a()` 返回结构到 e 全部字段的逐项映射。

反射实现与采集业务分开：`t.b`、`l4` 提供调用桥；native 侧决定查询哪个类/方法，最终由 Android Framework 或系统服务提供数据。

### Java 异步传感器采样

实际实现位于 [z6.java](../artifacts/jadx_out/sources/com/xingin/tiny/internal/z6.java)：

```text
z6.a(采样上限, 最小间隔, 其他调度参数)
  → 注册 SensorEventListener
  → onSensorChanged
  → 按传感器类型缓存 float[]
  → 按上限/间隔停止或汇总
  → k3.a(..., Map<type,Object[]>, ...)
  → native 命令 0xE3587B55
```

`tiny_r19.log` 第 401 行实际出现类型键 `1/2/6/9`：加速度、磁场、气压、重力。静态类型数组还包含 5（光照），但本次返回 Map 中没有 5，不能宣称此次取得了光照样本；也不能把类型 6 误写为陀螺仪。

源码在 onSensorChanged 中读取 values/accuracy/timestamp 传给内部包装构造器，但该构造器**只复制 float[] values**。所以不能仅凭构造参数断言 accuracy 和 timestamp 都保存或上传了。r19 的 hook 只打印了 Object[] 身份，没有完整的传感器数值。

## register 之外还看到了什么字段

下表“内容”描述捕获值；只有明确追到 API 的项目才视为 API 级来源确认。

| 类别 | 字段示例 | 已观察内容 |
|---|---|---|
| 应用与安装状态 | `x0/x1/x2/x3/x4/x5` | 包名、版本名/版本号、多项时间值、渠道 BaiDu；x3/x4 的具体时间来源仍应按 getter 确认 |
| Android 构建 | `x7–x19`、`x22/x23/x24` | msmnile、构建 fingerprint、build id、release-keys、user、Android 13、API 33、安全补丁日期、Google/Pixel 4 |
| 内核与显示 | `x26/x27/x28/x29/x30` | aarch64、内核版本/构建串、基带形字符串、1080×2280 与 dpi 440 |
| 网络状态 | `x43/x112` | wifi；DNS 地址列表 119.29.29.29、223.5.5.5 |
| 已加载代码路径 | `x126` | APEX/framework JAR、base.apk 的多个 dex、patch.apk、应用插件 APK 及 app_cache 下 dex 路径；不是“所有已安装应用列表” |
| 资源与运行状态 | `x105/x118/x128` | 提示音文件名形字符串、running、语言/屏幕/方向/夜间模式/ABI 配置描述 |
| 启动与安全状态 | `x213/x214/x215` | unlocked、orange、enforcing；值形态对应启动锁/验证启动/SELinux 状态，具体属性 getter 尚未在本轮逐项确认 |
| 构建信息交叉记录 | `x144` | 多个相同 build fingerprint 组成的数组；各元素来源待确认 |
| 运行时对象/组件 | `x198` | 应用 Activity 类名到字符串数组的映射，样本包含 IndexActivityV2；映射的完整生成语义待确认 |
| 环境查询失败 | `x129/x226` | “Cannot bind netlink socket: Permission denied” 原文，说明失败状态也会进入采集对象 |
| 检测/状态集合 | `x97` | 含 d1/d11/d18/s1…s11 的内嵌 JSON **字符串**；已观察状态值，但没有把每个编号映射成具体检测项 |
| 计数与资源统计 | `x208/x234/x235/x247/x258…` | 计数对象、多项时间/大小/状态、编号到浮点数的映射；各项事件语义不全 |
| 标识和证明形数据 | `x104/x135/x138/x143/x185/x205/x302/x303` | 多种 hex/base64/对象值；不能仅凭长度就指定为硬件 ID、哈希或签名算法 |

profile 片段在 `x227` 数组中断，开头可见证书主体字符串 `CN=DigiCert Global Root G2...`。这里只能说出现了证书主体信息的前缀，**未取得完整数组，也未将 x227 算入 66 个完整字段或 142 个并集字段**。

完整 96 字段 mua 明文见 [mua 分层文档](x-mini-mua-layers.md)，完整 22 字段 register 明文与具体来源见 [register 输入文档](gid-register-input.md)。

## 还观察到哪些 Android API 探询

`artifacts/runtime/tiny_r19.log` 有实际 Java 反射调用记录：

- 调试状态：`VMDebug.isDebuggingEnabled/isDebuggerConnected`、`Debug.isDebuggerConnected`，日志第 46–51 行。
- Wi-Fi：`WifiInfo.getFrequency/getHiddenSSID/getCurrentSecurityType/isRestricted` 及 DHCP 信息。
- 网络路由/代理：LinkProperties 的接口名、HTTP proxy、routes。
- 定位接口：`getProviderProperties/isProviderEnabled/getProviders/getLastKnownLocation`，第 126–137 行。**调用过定位接口不等于取得了有效经纬度**，当前未闭环到一个非空坐标字段。
- 运行时完整性：DexCache.location、线程栈、异常处理器、VMStack/Throwable 相关查询。
- 系统服务与包信息：ServiceManager、IPackageManager、设备 FeatureInfo。

这些是采集/探询行为证据，不自动等于成功返回，也不自动等于某个 x 字段已经上传。MediaDrm、触摸、GPU、su 路径、Wi-Fi 扫描等还存在静态接口/字符串证据；没有运行返回值和字段关联的，不能升级成“此次已实际采到”。

## GLM collect hook 的证据边界

保存的 `collection_audit/collect.log` 能证明入口时序，但它的采集归属存在两个限制：

- `win` 是全进程布尔变量。一个线程进入 sub_1CDADC 后，所有线程的 open/property 调用都可能被打印；日志中的模型文件、CPU/GPU 库相关内容不能仅凭时间邻近归到 libtiny。还缺调用线程、返回地址或调用栈。
- hook 把 `sub_1CCCCC` 注释成 JSON field writer，但它实际是基础采集器。真正已确认的 JSON 成员访问函数是 `sub_2BBB44`。输出 `JSONSET x2:std=...` 中的 x2 是“第几个寄存器参数”的标签，**不是 JSON 键 x2**。

因此本次字段清单来自真正的采集 JSON；API 与字段的关联优先使用 native 数据流、Java 源码和已验证的运行值，不用这个窗口日志逐条强行配对。

## Lua 的边界与后续未决项

此前已恢复的 Lua 默认脚本只采集包名和秒级时间，加上固定状态/版本等包装字段。当前没有证据把这里的大量 native/Java x 字段归到该 Lua 默认脚本；详见 [Lua 脚本捕获结论](lua-script-capture.md)。

尚缺完整 profile 明文、全部字段的 getter/返回值对应，以及 e 的业务回调逐项生成器。下一步有效证据是完整保存 sub_1CDADC/sub_1DF15C 的序列化输出，并按线程/调用链关联 sub_2BBB44 的键与实际赋值；仅扩大 libc 全局窗口日志不能解决字段归属。
