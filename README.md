# xhs-android

小红书 Android 客户端(9.54.0, build 9540805, arm64)协议逆向研究仓库。

定位:个人安全研究与学习记录。包含两类产出:

- **`docs/`** — 静态分析(jadx/IDA)、动态观测(Frida/EMU)的分析记录,结论均标注证据来源与边界;
- **`algorithm/`** — 还原协议的纯 Python 实现(仅标准库),是文档结论的可执行/可验证形式。

本仓库仅用于研究协议与客户端工作原理。请勿用于任何违反法律法规或目标平台服务条款的用途;使用者自行承担风险。

## 仓库结构

```text
algorithm/            # 纯算法与协议实现(Python >= 3.12, 零第三方依赖)
├── crypto/           #   标准密码原语: AES / X25519 / RC4
├── xmini/            #   x-mini 四件套: sig / s1 / mua / gid
├── shield/           #   libxyass shield(mode 4): s.xml 解包、摘要、封装
├── homefeed/         #   homefeed 完整请求流程
├── activate/         #   /api/sns/v1/user/activate 流程
└── tests/            #   离线 unittest + native 对拍向量 fixtures

docs/                 # 分析记录(按簇组织, 见下方导航)
artifacts/            # 本地证据库, 不入库(gitignore)
```

> `docs/` 中大量相对链接指向 `artifacts/`(指令 trace、EMU 对拍产物、Frida 日志、反编译输出、验证脚本等,约 8GB)。**克隆本仓库后这些链接是悬空的**;`artifacts/` 由分析过程在本机生成,不随仓库分发。

## 快速开始

```sh
# 环境: Python >= 3.12, 无第三方依赖;开发检查用 ruff(可选)
python3 -m unittest discover -s algorithm/tests -t .   # 离线回归(40 项)

# 纯算法 CLI
python3 -m algorithm --help
python3 -m algorithm shield --help      # 独立计算 shield 头(需 s.xml + message)
python3 -m algorithm homefeed --help    # build 离线构造 / send 联网
python3 -m algorithm activate --help    # build 离线构造 / send 联网
```

库接口示例、输入文件说明与模块迁移对照见 [algorithm/README.md](algorithm/README.md)。

## 结论状态速览(2026-11-27)

**已闭合(字节级对拍 / 联网验证)**:

| 结论 | 验证手段 |
|---|---|
| shield mode-4 全链:签名输入拼接 → 自定义 MD5 压缩上的 HMAC → 载荷序列化 → RC4 → 插入封装 → Base64 | 指令 trace 逐字节对拍 + 原始 ELF 独立执行(128 随机分组 + 19 种长度) + 联网 200 |
| s.xml `main_hmac` 解包:修改版 AES-128-CBC 密钥扩展(device_id 绑定) | ELF 对拍(64 组绑定串/13 种记录长度/10 个 padding 边界) |
| shield 写回路径:`Native.intercept` 收到 406 + `xy-ter-str` 时原样存储并同次重签重试 | 运行时方法映射 + ELF 分支验证(8 用例) |
| x-mini 入口链:`had.p → rjc.f.i → libtiny 命令 0x5E47912(wasm)` | Frida 全量 hook 实测(40s 窗口 46 次签名) |
| x-mini s1 / mua / gid 编码 | native 向量对拍(`algorithm/tests/fixtures/`) |
| activate FormBody 签名消息规则(path + 7 头字典序 + 精确编码表单) | App 内原生签名器双向量对拍 |
| 游客可见面 = homefeed + search/notes;用户域接口需登录 | 联网实测(同套签名在 search 上 code=0,用户域 -100) |

**未闭合 / 已知边界**:

- 首次空缓存 → sid/uid 的完整流程:`mode-1` challenge 的消费逻辑未实现;activate 被风控 `-18001` 拒绝,根因未定位(构造/谱系已排除,剩余假设:IP 级、x303 验签、after_register 策略);
- `xy-direction` 为 native 黑盒(homefeed 等实测恒 `14`,语义与取值分布未还原);
- `search_id`/`session_id` 等会话级 ID 的生成点未还原(实测 uuid4 可通过);
- `xsec_token` 生命周期未验证;
- libtiny VM / wasm 的全量结构(见 docs/08、docs/03,部分为静态推断);
- libxyass 其他 mode 的常量表与 mode-4 摘要是否同构未验证。

## docs 导航

| 簇 | 文档 | 内容 |
|---|---|---|
| 核心结论 | [shield-algorithm](docs/shield-algorithm.md) | shield mode-4 完整算法与 Python 实现 |
| | [shield-initialization](docs/shield-initialization.md) | s.xml/main_hmac 初始化、406 写回、空缓存行为 |
| | [06-x-mini-entry-chain](docs/06-x-mini-entry-chain.md) | x-mini 四件套唯一生成入口(Frida 实测) |
| | [api-endpoint-inventory](docs/api-endpoint-inventory.md) | search/note/user 接口清单 + 实测矩阵 |
| | [xy-headers-sources](docs/xy-headers-sources.md) | xy-* 头 Java 生成点全图 + SSK 路径 |
| x-mini 分层 | [07-x-mini-sig-layers](docs/07-x-mini-sig-layers.md) / [s1](docs/x-mini-s1-layers.md) / [mua](docs/x-mini-mua-layers.md) / [09](docs/09-x-mini-mua-layers.md) | 各头部逐层还原 |
| | [x-mini-gid-source](docs/x-mini-gid-source.md) / [gid-layers](docs/x-mini-gid-layers.md) / [gid-request](docs/x-mini-gid-request.md) / [gid-forge-flow](docs/x-mini-gid-forge-flow.md) / [gid-register-input](docs/gid-register-input.md) | gid 来源、register 流程与全自伪造链 |
| libtiny | [01](docs/01-app-basics.md) ~ [05](docs/05-libtiny-1668b8-indirect-jump.md), [08](docs/08-libtiny-vm-structure.md) | app 基础 / 静态分析 / wasm 模拟 / 间接跳转 patch / VM 结构 |
| | [cff-jni-onload](docs/cff-jni-onload-cleanup.md) / [single-function](docs/cff-single-function-cleanup.md) / [cross-function](docs/cff-cross-function-validation.md) | CFF 混淆清理过程与验证 |
| | [cff-pcode-958-evaluation](docs/cff-pcode-958-evaluation.md) | P-code + 轨迹引导去平坦化路线评估(9.58 实测,工具在 tools/cff/) |
| | [tiny-data-collection](docs/tiny-data-collection.md) / [lua-script-capture](docs/lua-script-capture.md) | 采集字段清单、.enc/Lua 脚本捕获 |
| 协议流程 | [homefeed-python](docs/homefeed-python.md) | 纯 Python homefeed 重放(联网 200) |
| | [user-activate](docs/user-activate.md) | activate 接口、表单、GLM 脚本问题清单 |
| | [api-homefeed-search-recon](docs/api-homefeed-search-recon.md) | homefeed/search 参数与单变量对照 |
| 审计/过程 | [xiaomi-anonymous-registration-audit](docs/xiaomi-anonymous-registration-audit.md) | 对 LLM 生成实验脚本的审计与结论撤回 |
| | [glm_experience](docs/glm_experience.md) | LLM 辅助分析的能力边界记录 |
| 新版本分诊 | [new-version-triage](docs/new-version-triage.md) | 版本监控、分诊三步、三档判定、脆弱点清单 |
| | [api-diff-958](docs/api-diff-958.md) | 9.54→9.58 接口层 diff(核心零变化,业务面增删清单) |
| 工具 | [tools/version_monitor.py](tools/version_monitor.py) / [tools/cff/](tools/cff/README.md) | Play 版本监控;libtiny CFF 去平坦化工具链(P-code + 轨迹引导) |

## 方法论约定

- 结论必须可对拍:优先 native 向量 / 指令 trace / 联网实测,静态推断单独标注;
- 文档内含少量已标注的"更正/撤回"段落,属于证据纪律的一部分,保留不改写;
- `algorithm/tests/fixtures/` 中的对拍向量来自分析用真机(含设备 UUID、由其派生的 shield key、会话元数据)。该设备已被服务端风控拉黑,相关密钥对线上已无效;向量作为回归测试基准保留。运行期身份材料(当前设备 s.xml、sid、profile)不入库,仅存于本地 `artifacts/`。
