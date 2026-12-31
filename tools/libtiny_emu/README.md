# libtiny init 全量模拟管线(tools/libtiny_emu)

对 libtiny.so 的 `.init_array` 全部静态构造函数做 Unicorn 离线模拟,在无网络、无真机条件下按版本提取:内嵌 Lua 启动包(`__p__` 及子块)、解密字符串表(API 端点/反检测清单/标记串族)、大块解码载荷。用于跨版本 payload 级对拍——比 sha256 整文件对拍深一层,能回答「重建是否伴随行为面变化」。

与 `tools/cff/` 的关系:`jni_emu.py` 只跑 `JNI_OnLoad` 单函数;本目录驱动**整个 init 链**(约 90 个构造函数,每项 10M 指令预算)。

## 脚本

| 文件 | 作用 |
|---|---|
| `init_emu.py` | init 链全量模拟主驱动:逐项运行 + 堆收集(C 字符串集 + ≥512B 非零 blob + sha256) |
| `track_strings.py` | 字符串归属:每个解密字符串归到产生它的 init 项(定位版本间新增行为) |
| `find_xrefs.py` | 消费方定位:按 buffer 地址反查镜像内指针全局 + .text ADRP/LDR 引用 |
| `function_metrics.py` | JNI_OnLoad 函数级结构指标(BR/BL/CSEL/常量池重叠率,四版对比) |
| `triage.py` | 阶段 1 结构分诊:节区指纹/动态符号/init_array 逐版 diff |

## 用法

```bash
# 全量 init 模拟(arm64 so)
python3 init_emu.py libtiny_9610_arm64.so --tag 9610 --out out
# 字符串→init 项归属
python3 track_strings.py libtiny_9610_arm64.so --tag 9610
# JNI_OnLoad 结构指标(改脚本内 FNS 锚点表后运行)
python3 function_metrics.py
```

依赖:unicorn 2.x、capstone、pyelftools。

## 验证状态(2026-12-31)

- **9.54 基线复现**:`__p__` Lua 启动包 12,787B,sha256=`a3eb82eb…e127d2`,与 docs/03 §6.1 记录逐字节一致;9 条 `api/v1/*` 端点、反检测清单(magisk/zygisk/xposed)、守护 dex 名全部恢复。
- 88–89/89–90 init 项正常返回;仅「native 版本串(2.10.x)所在项」在 Unicorn 中触发未处理 CPU 异常(字符串解出后才失败,四版同位一致,判模拟器指令覆盖问题,非版本差异)。
- 已在 9.54/9.58/9.60.2/9.61.0 四个 arm64 副本上全量对拍,结论见 [libtiny-rebuild-deepdive-959-961](../../docs/libtiny-rebuild-deepdive-959-961.md)。

## 边界

- 仅支持 arm64-v8a;v7a 需另写 32 位变体(R_ARM 重定位/Thumb)。
- TLS 重定位未处理,若未来 init 项踩 TLS 需补;`__cxa_atexit` 未实现(不影响本管线目标)。
- 首次运行新版本时,先对照已知锚点(JNI_OnLoad 地址来自 dynsym;init 项数来自 `.init_array`)确认加载正确。
