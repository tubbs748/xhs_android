# x-mini-gid 的网络来源与缓存链路

## 结论

`x-mini-gid` 的客户端来源已确认：**注册接口响应的 `data.g` → 全局 gid 字符串 → 签名结果中的同名请求头**。响应处理器把非空字符串原样交给 setter，没有在这段路径中做 SHA-256、加密、十六进制转换或逐请求计算。

当前设备使用的接口为：

```text
https://as.xiaohongshu.com/api/v1/register/android
```

此外存在完整的本地恢复路径：逻辑存储键 `x8` 保存一个“包名 → gid”的映射，当前包名是 `com.xingin.xhs`。当前进程实际使用 `libmmkv2.so` 回调作为存储后端。

因此应撤销旧文档中的“恒定设备标识”“跨次启动必然变化”这类过强表述。更准确的是：**服务端下发、客户端缓存并复用的标识；网络更新可以改变它，重启也可以恢复旧值**。服务端如何生成它、是否绑定设备、有效期及轮换条件，尚未从服务端实现或连续原始响应中确认。

本次证据包括原生代码、既有完整签名 trace、当前进程只读内存，以及原生响应解析器的离线执行；**本次没有新抓到 register 接口的真实 HTTP 响应包**，不能把离线构造的响应当成真实下发内容。

## 样本与地址口径

- ELF：`artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so`。
- SHA-256：`b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`。
- 所有 native 地址均为该 ELF 的相对偏移。
- 签名 trace：`artifacts/qtrace/qbdi_20261126_104131_libtiny.so+0x186b28_1.txt`，索引 ID `8cc5fa66-49fe-4201-ab6f-a9e9b2a4e7c0`，当时基址 `0x79baa02000`。
- 2026-11-26 只读内存快照：PID `28555`，基址 `0x79af86b000`；这是另一个运行窗口，不能把两个窗口的 gid 当成同一份响应。

## Layer 1：全局字符串 → 请求头

gid 的全局对象为 libc++ `std::string @ 0x8D3C20`，锁为 `0x8D6990`。

签名路径在 `0x2A124C–0x2A1278` 附近加锁，并在 `0x2A1274` 调用 `sub_151248(dst, &gid)` 复制该字符串，然后解锁。这里不读取 method、path、query、body 来重新生成 gid。

既有签名 trace 的数据流：

```text
gid 原有字符缓冲区 0x7aaf42f320
  → 0x7aaf51eba0（写入行 10844834–10844875）
  → 0x7aaf8da6e0（写入行 10845935–10845976）
  → JNI NewStringUTF（行 11662388）
  → x-mini-gid
```

header 名 `x-mini-gid` 的 JNI 日志在行 `11662261`。该次完整输出为：

```text
7f4ebc40b66654c4b968afbd0f1a0c14720cf8e947359dfd777a5857
```

它是 56 个 ASCII 十六进制字符。56 是实际样本长度，**不是响应解析器强制的格式约束**：离线执行已经验证普通的较短、非 hex 字符串也能到达 setter。

## Layer 2：注册响应 → gid setter

| 位置 | 已确认作用 |
|---|---|
| `sub_1CB670` | 发出注册请求并处理响应的 native 包装函数 |
| `0x1CB6D4` | 调用 `sub_2D3A80(2)`，获取注册 URL |
| `0x1CBA10` | 调用网络包装函数 `sub_1CA834`；Content-Type 为 `application/json` |
| `sub_2D52F4` | JSON 解析入口 |
| `sub_2BBB44` | JSON 成员查找，先 `data`，再 `g` |
| `0x1CBB50` | 调用 `sub_1BD43C(package, g.data, g.size, 1)` |

加密字符串初始化完成后的运行时值也已直接读取：`qword_8D66C8 → "data"`、`qword_8D66B8 → "g"`、`qword_8D25E0 → "application/json"`。

URL 选择器的当前状态为 `byte_8EA468=0`、`byte_8D2F10=1`，选择 `qword_8D6A10` 表。其索引 0、1、2 分别为 `profile/android`、`cfg/android`、`register/android`，host 都是 `as.xiaohongshu.com`。另一张表 `qword_8D6A60` 对应 `as.rnote.com`；还有自定义端点字符串分支，因此不能把当前 host 写成所有配置下都固定不变。

把已验证的响应处理行为简化为：

```python
def handle_register_response(network_ok, response):
    if not network_ok:
        return False
    data = response.get("data")
    if not isinstance(data, dict):
        return False
    g = data.get("g")
    if not isinstance(g, str):
        return False
    if g:
        set_gid(package_name, g, persist=True)
    return True
```

这是解析器的语义示意，输入 `response` 已完成 JSON 解码；不包含网络包装层、JSON 错误处理、线程及锁。尤其不要把包装层返回成功等同于服务端业务 `code=0`。

### 原生离线执行验证

脚本 [probe_gid_response.py](../artifacts/scripts/probe_gid_response.py) 在 Unicorn 中执行原始 `sub_1CB670` 和 JSON 解析代码。替换范围明确为：URL 查询、网络返回、setter 观察点、Java 包信息与 libc C locale。没有发网络请求，也没有修改手机状态。

| 离线输入 / 条件 | 是否调用 setter | 包装函数返回值 |
|---|---|---:|
| `{"data":{"g":"offline-gid-123"}}` | 是，字节原样，persist=1 | 1 |
| `{"data":{}}` | 否 | 0 |
| `{"data":{"g":123}}` | 否 | 0 |
| `{}` | 否 | 0 |
| 网络包装层返回失败，响应中有 g | 否 | 0 |
| `{"data":{"g":""}}` | 否，不以空串覆盖原值 | 1 |
| `{"code":-100,"data":{"g":"still-a-string"}}`，网络包装层返回成功 | 是，persist=1 | 1 |

7 个用例均通过。最后一个用例只证明**这个解析函数本身没有额外检查顶层 `code`**，不代表真实网络层或服务端会允许该组合。

报告：`artifacts/emu_out/gid/response_replay.json`。复现命令：

```sh
.venv/bin/python artifacts/scripts/probe_gid_response.py
```

## Layer 3：setter → 包名映射 → 持久化

setter 范围为 `[0x1BD43C, 0x1BD728)`。主要步骤：

```text
lock(0x8D6990)
std::string_assign(global_gid @ 0x8D3C20, bytes, length)  // 0x1BD490
unlock

if persist:
    lock(0x8D88C8)
    gid_map[package_name] = gid                         // 0x1BD528
    serialize_and_store("x8", gid_map, flush=1)        // 0x1BD574
    unlock

启动携带 gid 副本的通知线程（pthread_create @ 0x1BD6BC）
```

映射对象在 `0x8D3C38`。网络路径的包信息对象为 `0x8DA440`，其首个字符串作为映射键；恢复路径从 `0x8E2BB0` 取得包名。当前内存映射实际内容为：

```json
{
  "com.xingin.xhs": "7f4e8a82e2d054c4b968a36f0f1a0c14720cb079473593ef7794e757"
}
```

该值与同一时刻 `0x8D3C20` 的内容逐字节相同。`qword_8D3390 → "x8"` 是**存储键名**，与 Lua 调度器对象中同名的 `x8` 字段不是同一个概念。

序列化函数 `sub_2E6FF0` 将映射编码后调用 `sub_3286FC(key, key_len, bytes, len, flush)`。编码布局为：

```text
uint32 LE entry_count
对每个 entry:
    uint16 LE package_name_length
    package_name_bytes
    uint16 LE gid_length
    gid_bytes
```

这是 `x8` 对应的逻辑 value 格式，**不是整个 MMKV 文件的格式**。当前单项的包名为 14 字节、gid 为 56 字节，因此此逻辑 blob 为 `4 + 2 + 14 + 2 + 56 = 78` 字节；这个长度是根据已恢复序列化代码和当前映射计算的。

### 当前使用的存储后端

必须按实际跳转表核对分支，不能只看扁平化伪代码中的 case 顺序：在 `sub_3286FC` 中，`byte_8D7400=1` 跳到 `0x3287D4`，走外部回调；0 才走 native 双存储对象 `0x8DB808 / 0x8DB8F0`。

当前外部回调 `off_8EA448` 的地址为 `0x79c4d0534c`，根据 `/proc/28555/maps` 落在 **`libmmkv2.so + 0x3534C`**。控制块 `0x8DBA64` 的启用标记为 1，句柄在 `0x8DBA68`。沿句柄读取出的当前存储文件为：

```text
/data/user/0/com.xingin.xhs/.bistore/a6de269810198701a152619ebd19abc1
/data/user/0/com.xingin.xhs/.bistore/a6de269810198701a152619ebd19abc1.crc
```

该路径是本次设备的实际实例，文件名不能视为通用常量。本次只读复制的主文件为 16,384 字节，未直接检出明文 `x8` 或当前 gid。因此普通字符串搜索无法用于证明“没有缓存”；本次没有继续还原 MMKV 文件的加密/编码层，也没有声称已从磁盘文件离线解出 gid。**已直接提取的是进程内的 gid 和包名映射。**

## Layer 4：启动恢复与缺值行为

`sub_1BD728` 调用 `sub_2E5FA8("x8", 2, &map, 0)`，后者经 `sub_3295C0` 读取逻辑 blob，并按上面的布局反序列化。读取成功后更新全局映射，查询当前包名，命中时在 `0x1BD848` 调用同一个 setter，**persist=0**，避免恢复后再写盘。

初始化 `sub_155284` 把全局 gid 的 24 字节清零；已定位的赋值来源是初始化、网络 setter 和缓存恢复，没有发现本地 SHA/随机数计算一个临时 gid 的回退路径。缓存读取失败或查询未命中时，恢复路径不提供新的 gid；这不等于已经验证了所有冷启动失败场景最终如何对外返回请求头。

另有消费者 `sub_28B694 / sub_2D50A8` 会检查 gid 是否为空，再决定是否向其 JSON 对象加入该字段。这支持“缺值需要单独处理”的判断，不能据此虚构一个本地默认标识。

完整状态流为：

```text
初始化为空
   │
   ├─ x8 缓存命中当前包名 ─→ set_gid(..., persist=0)
   │
   └─ register 响应 data.g 非空 ─→ set_gid(..., persist=1)
                                      │
                                      ├─ 全局 gid
                                      └─ x8[package] 持久化

每次签名：加锁复制全局 gid ─→ x-mini-gid
```

## 注册请求的输入

请求加密已实现并对拍，见 [gid 请求加密分层还原](x-mini-gid-layers.md) 和 [Python 实现](../algorithm/xmini/gid.py)。

GLM 的完整 register hook 样本已经拆解：外层 1834 字节 JSON，`d` 的加密前明文为 1596 字节、22 个字段。已用同会话 key/IV 重算并逐字节匹配密文。外层字段、完整明文、各采集来源和证据边界见 [gid 注册请求的上传内容与来源](gid-register-input.md)。这补齐的是请求侧，原始服务端响应仍需单独关联。

## 证据文件与继续分析位置

`artifacts/emu_out/gid/` 保存了 `live_state.json`、`live_endpoints.json`、`live_gid_map.json`、`live_mmkv_object.json`、`current_maps.txt`、`response_replay.json`，以及相关 native 函数的反编译快照。`1bd43c-full.c` 保留完整 setter 伪代码；其他伪代码可能有 JUMPOUT 或栈恢复警告，关键结论已结合指令、解码后的函数指针和执行结果核对。

下一步若需要确认**具体一次服务端更新的原始内容和时间**，应观察 `sub_1CA834` 在 register 调用中的响应字符串，以及 `sub_1BD43C` 的 `bytes/length/persist`，将相同时间窗口的 HTTP 响应、全局变化和落盘写入关联起来。若需要磁盘独立提取，应继续分析 `.bistore` 对应 MMKV 实例的解码参数；客户端目前没有足够证据还原服务端 gid 生成算法。
