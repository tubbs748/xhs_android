# Android 请求算法包

仅依赖 Python 标准库。把纯算法、协议封装、请求流程、网络 I/O 和测试分开；逆向记录保留在 [docs](../docs/)，设备状态和联网结果保留在 `artifacts/`。

## 目录与职责

```text
algorithm/
├── __init__.py
├── __main__.py          # python -m algorithm
├── cli.py               # 参数解析、输入输出文件、子命令分发
├── crypto/              # 标准密码原语，无业务常量或网络访问
│   ├── aes.py
│   ├── x25519.py
│   └── rc4.py
├── xmini/               # x-mini 协议
│   ├── sig.py           # 请求消息、SHA-256 和摘要变换
│   ├── s1.py            # counter、摘要变换、AES/CRC 封包
│   ├── mua.py           # Session 生命周期、采集 JSON 编码
│   └── gid.py           # 注册请求编码；gid 本身由服务端提供
├── shield/              # libxyass mode 4
│   ├── storage.py       # s.xml/main_hmac 解包与设备绑定
│   ├── digest.py        # 自定义 hash / HMAC
│   ├── tables.json      # 原始 ELF 验证过的轮常量
│   └── envelope.py      # GET 消息拼接、载荷、RC4/Base64
├── homefeed/            # 已注册设备的完整 homefeed 请求流程
│   ├── params.py        # endpoint、query 与采集信号序列化
│   ├── client.py        # 初始化、会话/counter 状态、签名编排
│   └── transport.py     # HTTPS、CookieJar、gzip 与响应检查
├── activate/            # activate POST、表单编码、响应与受限重试
│   ├── params.py
│   ├── client.py
│   └── transport.py
└── tests/               # unittest 离线测试
    ├── fixtures/        # 原生向量及重构前的确定性请求
    ├── test_cli.py
    ├── test_homefeed.py
    ├── test_shield.py
    └── test_xmini_*.py
```

依赖方向是 `homefeed / activate → xmini / shield → crypto`。`cli` 调用库接口并处理文件输出，库模块不读取测试 fixture、不调用 ADB/Frida。`homefeed.transport` 和 `activate.transport` 负责联网；mua/gid 编码与所有签名算法都可以离线调用。shield 轮参数通过包资源读取。

## 稳定调用接口

```python
from algorithm.activate import ActivateClient
from algorithm.homefeed import HomefeedClient
from algorithm.shield import load_hmac_key, shield, shield_from_xml
from algorithm.xmini import Session, encode_register_session, x_mini_sig, x_mini_s1
```

各包的 `__init__.py` 显式导出公共 API。需要分析特定实现时再导入 `algorithm.xmini.s1`、`algorithm.shield.digest` 等内部模块。标准 RC4 只有 `crypto/rc4.py` 一份实现；shield 层的同名函数仅提供默认协议密钥。

此次迁移的低层导入路径：

| 原模块 | 当前模块 |
|---|---|
| `algorithm._aes128` / `_x25519` | `algorithm.crypto.aes` / `crypto.x25519` |
| `algorithm.xmini_sig` / `xmini_s1` | `algorithm.xmini.sig` / `xmini.s1` |
| `algorithm.xmini_mua` / `xmini_gid` | `algorithm.xmini.mua` / `xmini.gid` |
| `algorithm.shield_hash` / `shield_init` | `algorithm.shield.digest` / `shield.storage` |
| `algorithm.test_*` | `algorithm.tests.test_*` |
| `algorithm/fixtures/` | `algorithm/tests/fixtures/` |

仓库内脚本和文档已同步迁移。`from algorithm.homefeed import HomefeedClient` 与原有 shield 包级接口保持不变。旧 `shield_hash` 中重复的 RC4、载荷拼装、header 和演示代码已移除；统一使用 `algorithm.shield`。

## 命令行

```sh
python3 -m algorithm --help
python3 -m algorithm homefeed --help
python3 -m algorithm shield --help
python3 -m algorithm activate --help
```

纯 Python homefeed：

```sh
python3 -m algorithm homefeed build \
  --profile artifacts/emu_out/homefeed_python/inputs/profile.json \
  --telemetry artifacts/emu_out/homefeed_python/inputs/telemetry.json \
  --prefs artifacts/emu_out/homefeed_python/inputs/s.xml \
  --out artifacts/emu_out/homefeed_python/build
```

`build` 不联网；换成 `send` 会发送一次请求。设备 profile、采集明文和注册缓存仍是显式输入，说明见 [homefeed-python.md](../docs/homefeed-python.md)。

独立计算 shield：

```sh
python3 -m algorithm shield \
  --prefs algorithm/tests/fixtures/shield/s.xml \
  --message algorithm/tests/fixtures/shield/message.bin \
  --device-id 2261a27b-6e87-4e47-abb9-4d3d5b03bcfc \
  --build 9540805 --timestamp-ms 1795688004710 --time-offset-ms 914100
```

上述为固定原生验证样本。旧模块命令 `python3 -m algorithm.homefeed ...` 与 `python3 -m algorithm.shield ...` 仍可用，均转发到同一个 CLI；不再支持直接执行内部 `.py` 文件。

## 验证与格式

独立算法回归（31 项，无网络）：

```sh
python3 -m unittest discover -s algorithm/tests -t .
```

可选的既有抓包/harness 集成回归（依赖本地 artifacts，9 项）：

```sh
PYTHONPATH=artifacts/harness python3 -m unittest test_api_probe
```

重构回归包含固定随机数和时钟下的完整请求对照，覆盖 query、mua、sig、s1、shield 的字节一致性。HTTP 测试使用内存响应检查 Cookie、gzip、406 判定，不访问线上服务。此前联网 200 的证据见 [homefeed 验证文档](../docs/homefeed-python.md)，此次结构整理不需要重复发请求。

开发时用 Ruff 检查导入、基础错误和格式；配置位于根目录 `pyproject.toml`，不增加运行时依赖：

```sh
uvx ruff check algorithm
uvx ruff format --check algorithm
```

## 激活接口

`python3 -m algorithm activate build|send --config CONFIG --telemetry TELEMETRY --prefs S_XML --out OUTPUT`。

配置模板为 [activate/config.example.json](activate/config.example.json)，填入同一设备的实际资料。当前需要已有 mode-4 key；首次空缓存的完整初始化尚未实现。POST 编码、原生对拍、406 处理和 GLM 脚本的问题见 [activate 分析](../docs/user-activate.md)。
