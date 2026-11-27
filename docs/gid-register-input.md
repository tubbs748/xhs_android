# gid 注册请求的上传内容与来源

完整分层算法、Python 实现、测试向量和各阶段 hexdump 见 [gid 请求加密分层还原](x-mini-gid-layers.md)。

## 结论与证据范围

`/api/v1/register/android` 上传的是 **客户端采集的设备/运行环境数据，加上会话参数、已有 gid 和 Java 补充信息**。它不把某个业务 URL、query、body 当作 gid 的计算输入；新的 gid 来自注册响应 `data.g`。

本次直接拆解 GLM 的 `/tmp/gid_reg/early.log`、`early2.log`、`early3.log`。完整样本来自 `early3.log` 的 PID **20814**，libtiny 基址 **0x79b2e79000**。日志快照已复制到 `artifacts/emu_out/gid/glm_capture/`，避免临时目录变化影响复核。后续 GLM 保存的 `/tmp/gid_reg/register_body.json`、`device_info.json` 与本次从日志独立提取的两个 JSON 逐字节一致。

本样本：

| 层 | 实际内容 | 长度 |
|---|---|---:|
| 采集明文 | 22 个顶层字段的紧凑 JSON | 1596 字节 |
| zlib 压缩 | 默认压缩级别，含 zlib 包装 | 839 字节 |
| PKCS#7 | 补 9 个 `09` | 848 字节 |
| AES-128-CBC 密文 | 与 mua 共用 `sub_1BFA48` 封装链 | 848 字节 |
| 外层 `d` | 无 `=` 的 Base64URL | 1131 字符 |
| 最终上传 JSON | `a/c/d/e/g/k/p/s/u/v` 共 10 个字段 | 1834 字节 |

验证不是只比较长度：在确认 PID、模块基址与日志一致后，只读取得同一进程的 key/IV，核对当前会话公钥等于请求 `k`，用恢复的 Python 算法重新加密这 1596 字节，**全部 848 字节与上传 `d` 解码后的内容完全一致**。

这次没有新注入 hook、重启应用或主动发送注册请求。使用的是 GLM 已抓到的请求构造现场，加上同一进程的只读内存。请求已进入网络包装函数、包装函数返回 1；未把这一返回值解释成服务端业务 `code=0`。

## 从 hook 结构恢复真正的请求

`early.log` 中 `sub_1CA834` 的 X6 指向调用者栈上的字符串对象。根据 libc++ 长字符串布局，前三组相关对象为：

| 相对 X6 | 对象内长度 / 指针 | 本次含义 |
|---|---|---|
| `+0x00` | `+0x08` 长度，`+0x10` 指针 | 最终上传 JSON，1834 字节 |
| `+0x18` | `+0x20` 长度，`+0x28` 指针 | 同一上传 JSON 的另一个副本 |
| `+0x30` | `+0x38` 长度，`+0x40` 指针 | 加密前采集 JSON，1596 字节 |

这是 register 调用者的局部对象排列，**不是所有 `sub_1CA834` 调用共有的 96 字节协议结构**。采集明文在相邻栈变量中保留，不代表它作为明文 HTTP body 同时发送。

原来的 `early.log` 只打印了 JSON 的前几十字节；`early2.log` 的 `FULLSTR +10 len=4` 是把字符指针的存储位置误当作 `std::string` 对象。`early3.log` 才打印到完整 JSON，但读了超出字符串实际长度的内存，后面带有乱码。提取时只取 JSON 解码器识别出的完整首个对象，随后校验它的字节数与对象长度一致，丢弃尾随内存。

URL 同样按 X2 的长度截取：register 的长度为 `0x32=50`；Content-Type 按 X5 的 `0x10=16` 截取。日志中域名后面的乱码不是 URL 参数。

另外，旧 hook 对 `sub_1CB670` 打印的是 `args[1]`，虽然标签叫 `a1`。真正第一个实参是 X0/`args[0]`，为 C++ 字符串对象。不能据旧标签推断函数签名。

## 外层字段

| 字段 | 本次值或结构 | 来源 / 解释 |
|---|---|---|
| `a` | `ECFAAF01` | SDK app id，封包器读取 native 配置字符串 |
| `c` | `39` | native 数值状态；封包器从 `0x864A20` 读取。其他捕获分别为 41、38，不能写成固定 1；离线初始化的 1 只是初始环境值 |
| `d` | 1131 字符 | 下述 22 字段 JSON 经 zlib、PKCS#7、AES-CBC、Base64URL 生成 |
| `e` | 10 个键的对象 | 公共封包器结合 Java 回调等运行时数据组装的附加信息，独立于 `d` |
| `g` | 已缓存的 gid | 请求发出前的已有 gid；本次与 `x145["com.xingin.xhs"]` 相同。空字符串时封包器省略该字段 |
| `k` | 64 个 hex 字符 | 此会话的 X25519 客户端公钥；不是 AES key |
| `p` | `a` | 平台标记 |
| `s` | 128 个 hex 字符 | 此会话初始化生成的 64 字节随机值；不是签名结果 |
| `u` | `000000006ae5d6af41d31dc9a410ac8eb430a68c` | 与既有 uniform_id 一致；不要与 `e.uid` 混同 |
| `v` | `2.10.5` | SDK 版本 |

`e` 的真实内容如下。字段名本身不是生成算法的证据，尤其 `uid` 不能直接解释为已登录账号 ID；该设备此前没有登录。

```json
{
  "cc": 52,
  "dd": 1795684019151,
  "device_id": "2261a27b-6e87-4e47-abb9-4d3d5b03bcfc",
  "kk": "9CF7B889208686F2F64F7A40DF81FB23",
  "now": 1795684021377,
  "rr": "0",
  "sid": "session.1779691339464260592563",
  "tt": "MEUCIAxSkYogRayH8PUJVpi37ZiBudtQjWIF3pLTeWSynYa4AiEAwhGCeRqSL38bvMLrkf4+46YvKoIaS5nYaeGAmGd+ayI=",
  "uid": "68ee0bda0000000037028d8e",
  "vv": 2
}
```

封包器 `sub_1C03CC` 可见 Java 回调 `sub_31EED4(..., 0x9A6C3AE7, 0)`，随后处理返回对象并填充补充信息。`device_id/sid/uid/kk/tt` 的逐项 Java 生成器尚未全部确认，不能把 `kk` 指定为 MD5、把 `tt` 指定为某种签名算法。

## 22 个明文字段及来源

下表区分代码确认与仅从内容能观察到的含义。完整原始 JSON 随后列出。

| 字段 | 本次内容 | 来源及确认程度 |
|---|---|---|
| `x20` | `google` | `ro.product.brand`；`sub_1CCCCC` 的属性读取链确认 |
| `x21` | `arm64-v8a,armeabi-v7a,armeabi` | `ro.product.cpu.abilist`；同一属性读取链确认 |
| `x25` | `flame` | `ro.product.name`；同一属性读取链确认 |
| `x231` | 53701750784 | `/data` 的文件系统总容量：`f_blocks * f_frsize` |
| `x232` | 53701750784 | `/sdcard` 的文件系统总容量：`f_blocks * f_frsize` |
| `x236` | 9840660480 | `/data` 的可用容量：`f_bavail * f_frsize` |
| `x237` | 9840660480 | `/sdcard` 的可用容量：`f_bavail * f_frsize` |
| `x46` | `c3b871b564346fd3` | 来自 Java 回调路径，16 个 hex 字符；尚未证明就是 Android ID，不以外观命名 |
| `x47` | 35 字符 UUID 形字符串 | `sub_2E9354` 读取 `/proc/sys/kernel/random/boot_id`，缓存到 `0x8DB3E0` 对应对象后加入 JSON；有末位截断，见下文 |
| `x49` | 当前 `base.apk` 安装路径 | 包信息初始化 `sub_2E97A8`，取字符串对象 `0x8DA4C0`；值为本应用 APK 路径 |
| `x76` | `8` | `sub_2EBB68` 返回结构中的一个整数，底层缓存由 `sub_2EAB18` 初始化；尚未把具体采集 API 闭环，不直接等同于 CPU 核数 |
| `x77` | `flame` | 产品/硬件名称形字符串；完整属性读取来源待确认，不能仅因与 `x25` 相等就合并来源 |
| `x85` | 64 个 hex 字符 | 异步结果缓存 `0x8DB7E8`，经完成标记/等待后读取；尚未证明其原始输入或摘要算法 |
| `x86` | 40 个大写 hex 字符 | `sub_2E33A4` 初始化的结果，经原生缓存加入；未证明是 APK 证书 SHA-1 |
| `x110` | 35 字符 UUID 形字符串 | `sub_2E9588` 读取 `/proc/sys/kernel/random/uuid`，缓存到 `0x8DB408` 对应对象后加入 JSON；有末位截断 |
| `x123` | `Dalvik/2.1.0 ...` | 系统 User-Agent 形字符串；native 获取/缓存链为 `sub_2E4174`，更深的 Java 调用语义待补齐 |
| `x128` | `config: ...` 与 `abi: ...` 两行 | Android 资源配置与 ABI 描述，包括语言、屏幕尺寸/dpi、方向、夜间模式等；这里确认内容，不声称已还原具体采集 API |
| `x137` | `A0809E9537AF464661004A56CC971ED8` | 7 个运行时 32 位值按内存字节拼接后做 MD5，大写 hex；已逐字节复算 |
| `x145` | 包名 → gid 对象 | 与已有 gid 映射语义和值一致；本次存的是更新前 gid |
| `x165` | 9 个编号键对应的连字符分隔记录 | 结构化环境记录，含时间戳形、数值及 hex 分量；各编号对应的对象和分量定义未完成，不能直接宣称为已确定的文件 inode/检测列表 |
| `x180` | 36 字符 UUID 形字符串 | 本次真实存在的标识；来源与生命周期尚未确认，不归类为账号 ID 或 boot_id |
| `x189` | 一条连字符分隔记录 | 与本样本 `x165["4"]` 完全相同；具体对象和格式定义待确认 |

容量计算来自 `sub_1CCCCC` 中的乘法，分别使用 statfs 快照中的 `+0x10 / +0x20` 与 `+0x48`。`sub_2E51CC` 获取 `/data` 的 statfs，`sub_2E536C` 获取 `/sdcard` 的 statfs；运行时路径字符串槽分别是 `0x8D65D8`、`0x8D65A8`。本设备两组数值相同不代表所有设备都相同。

### UUID 字符串的末位截断

当前内核完整 boot_id：

```text
dfd7c5f7-8d06-4597-8b76-94c2d3e1cacb
```

实际 `x47`：

```text
dfd7c5f7-8d06-4597-8b76-94c2d3e1cac
```

`sub_2E9354`、`sub_2E9588` 使用 `sub_512A7C` 读取相应文件，反向跳过换行后，把“最后一个非换行字符的位置”传给 `sub_151998`（字符串 erase），从该位置删到末尾。因此在这些样本中不仅删掉换行，也删掉了 UUID 最后一位。它们不是 hook 按 35 字符截断产生的假象：完整明文已通过密文重算验证。

`x47` 反映内核启动标识；`x110` 来自内核随机 UUID 接口，在 native once 缓存建立时读取，不能当作稳定的硬件唯一标识。

### x137 的已确认计算

按以下顺序各取 4 字节：

```text
0x8E2CB8, 0x8E2CC8, 0x8E2CD0, 0x8E2CD8,
0x8E2CE0, 0x8E2CE8, 0x8E2CF0
```

本次得到的 28 字节：

```text
600aec6f a008ec6f 6009ec6f c009ec6f 2009ec6f 800aec6f 4008ec6f
```

`sub_50AE5C` 逐段更新摘要，再输出大写 hex。复现：

```python
import hashlib
raw = bytes.fromhex("600aec6fa008ec6f6009ec6fc009ec6f2009ec6f800aec6f4008ec6f")
assert hashlib.md5(raw).hexdigest().upper() == "A0809E9537AF464661004A56CC971ED8"
```

这确认了拼接方式和 MD5 结果。七个运行时槽的进一步语义尚未全部还原，不能把它们改写成硬编码的设备属性或固定常量。

### 完整采集明文

下面是原始 1596 字节 JSON；保留原始顺序、类型和转义。

```json
{"x110":"8e311bf6-5bdc-4e8a-b68a-da9edf0f069","x123":"Dalvik/2.1.0 (Linux; U; Android 13; Pixel 4 Build/TP1A.220624.014)","x128":"config: b+zh+Hans+CN,en-rUS-ldltr-sw392dp-w392dp-h774dp-normal-long-notround-widecg-highdr-port-notnight-440dpi-finger-keysexposed-nokeys-navhidden-nonav-2214x1080-v33\nabi: arm64-v8a,armeabi-v7a,armeabi\n","x137":"A0809E9537AF464661004A56CC971ED8","x145":{"com.xingin.xhs":"7f4e92bf8d5354c4b968a7fb0f1a0c14720cff4947359c9e77941267"},"x165":{"1":"1795683705628947144-96-64807-0000fd2700000000-4076150800","10":"1795684022512312045-2130262-5-0000000000000000-16914836","11":"1795684019158978378-2084508-5-0000000000000000-16914836","12":"1230768000000000000-47-64775-0000000000000000-1702057286","2":"1795684018938978356-2120402-113-0000000000000000-16914836","4":"1793093510805733614-882-64807-0000fd2700000000-4076150800","6":"1795670854684333619-3177-64807-0000fd2700000000-4076150800","7":"4210263593333641-21728-18-0000000000000000-16914836","9":"4210263586666974-21607-18-0000000000000000-16914836"},"x180":"b53cf860-98e8-4c89-abcc-f48454b0b3a8","x189":"1793093510805733614-882-64807-0000fd2700000000-4076150800","x20":"google","x21":"arm64-v8a,armeabi-v7a,armeabi","x231":53701750784,"x232":53701750784,"x236":9840660480,"x237":9840660480,"x25":"flame","x46":"c3b871b564346fd3","x47":"dfd7c5f7-8d06-4597-8b76-94c2d3e1cac","x49":"/data/app/~~NhIAoTjnn_f5yEI4DskJDA==/com.xingin.xhs-u_3cKoxPJtnHXIViM4DLeg==/base.apk","x76":8,"x77":"flame","x85":"1b336bbd8cfaadd05ee61335bdf799630b92cddffbdefe1d007ab04541780744","x86":"4BD3DB108CE08BF05DB22701F3A3B6FEBDB4C62D"}
```

## 采集、封装、发送的函数链

```text
sub_2AF010：register worker
  sub_1CCCCC：基础属性、statfs 字段
  sub_1CDADC：其余采集项，受可用性和时间预算约束
  sub_181A58：序列化采集 JSON
  sub_1C03CC(out, {plaintext_ptr, plaintext_len}, 1)
    组装 a/c/g/k/p/s/u/v 等外层字段
    sub_1BFA48(plaintext, length) → d
      sub_50BE00：zlib
      sub_50F26C：PKCS#7
      sub_510478：AES-128-CBC
      sub_50E2DC：Base64URL，不带 padding
    结合 Java 回调等补充 e
  sub_181A58：序列化最终请求 JSON
  sub_1CB670
    sub_2D3A80(2)：register URL
    sub_1CA834：网络包装
    解析响应 data.g → gid setter
```

worker 中关键调用：`0x2B0204`、`0x2B0228` 为两个采集器，`0x2AFE84` 为采集 JSON 序列化，`0x2AF7A0` 为公共封包器，`0x2AF248` 为外层序列化，`0x2AFA4C` 为 register 发送处理器。公共封包器在 `0x1C5CE4` 调用 `sub_1BFA48`。

本次 register 的采集预算参数是 `0x3E8=1000`。相邻 profile 路径还出现 `0x7D0=2000`。字段集合取决于具体调用路径、缓存与采集成功情况；**22 是该次已验证样本的数量，不是协议永远只有 22 项**。

## 与 mua 的关系

共用的是会话材料与 `sub_1BFA48` 的加密封装。register 的 `d` 本次含 22 字段；先前 mua 的 B 段含 96 字段。不能互换这两个明文集合，也不能把完整 `mua=A.B.` 当作注册 body。

同次请求的 `g` 和 `x145[包名]` 都可以携带之前缓存的 gid，因此“向服务端获取 gid”与“请求中已有 gid”并不矛盾。

本次会话重算参数和验证报告见 `artifacts/emu_out/gid/glm_capture/validation.json`。这些是样本参数，不是跨启动通用 key/IV。

## 单独排除 SSL_write 长度 749 的请求

用户指向的 `early.log` 第 86–110 行能恢复一份完整的 749 字节 HTTP 写入：

```text
POST /api.php?format=json&t=1 HTTP/1.1
Host: b-gtc.gepush.com
Content-Length: 214
Content-Type: application/json; charset=utf-8
GT_C_T: 1
GT_C_K: ...
GT_C_V: ...
GT_C_S: ...
GT_T: ...
```

拆分结果是 **535 字节 HTTP 头部（含分隔符）+ 214 字节二进制 body**。这属于个推/Getui 相关通信，不是 `as.xiaohongshu.com/api/v1/register/android`。包内 `com/getui/gtc/c/b.java` 也包含 `b-gtc.gepush.com` 配置。不能因它在 register 日志附近出现，就把它的 body 或 GT 系列头当作 gid 的算法。

这里只完成归属与字节拆分，没有解密其 214 字节内容。Content-Type 写 JSON 也不代表 SSL_write 此层的 body 仍是明文 JSON。

## 可复核文件

- [完整上传 JSON](../artifacts/emu_out/gid/glm_capture/register-envelope.pretty.json)
- [完整采集 JSON](../artifacts/emu_out/gid/glm_capture/register-plaintext.pretty.json)
- [精确原始采集字节](../artifacts/emu_out/gid/glm_capture/register-plaintext.json)
- [重算验证报告](../artifacts/emu_out/gid/glm_capture/validation.json)
- [字段来源快照](../artifacts/emu_out/gid/glm_capture/field_sources.json)
- [日志提取与验证脚本](../artifacts/scripts/extract_gid_hook.py)
- [分离的 Getui 请求头](../artifacts/emu_out/gid/glm_capture/getui-headers.txt)

离线复核命令：

```sh
.venv/bin/python artifacts/scripts/extract_gid_hook.py
```

该命令不连接手机、不发送网络请求；验证请求副本一致、明文加密结果一致、x137 的 MD5、boot_id 的截断关系，以及无关 Getui 请求的总长度和 body 长度。

未完成的边界是：`e` 内各项、`x46/x76/x77/x85/x86/x128/x165/x180/x189` 的全部底层采集语义及生成器。不能因封包算法闭环，就把这些字段的含义也标成全部已还原。

采集入口、Java 反向调用、异步传感器以及 register 之外的字段覆盖，见 [libtiny 数据采集位置与已观察字段](tiny-data-collection.md)。
