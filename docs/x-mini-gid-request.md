# x-mini-gid 注册请求侧

请求侧的完整结论已合并到以下文档：

- [gid 请求加密分层还原](x-mini-gid-layers.md)：X25519 会话、zlib、PKCS#7、AES-CBC、Base64URL、完整外层 JSON，以及 Python 实现和真实请求对拍。
- [注册请求的上传内容与来源](gid-register-input.md)：GLM hook 的 22 字段明文、可选外层字段、字符串对象布局和字段来源。
- [采集位置与已观察字段](tiny-data-collection.md)：native/Java 采集入口与其他采集样本。
- [gid 响应与缓存](x-mini-gid-source.md)：服务端 data.g 到全局/持久化/请求头。
- [伪造设备注册流程](x-mini-gid-forge-flow.md)：伪造采集数据端到端注册 gid + 匿名 uid，已实测通过；含服务端行为实测（四件套头非必需、k 自派生密钥、极简信封可注册）。

旧分析中“d 未解”“k/s 含义未定”“1596 字节 JSON 与 d 关系未定”已被逐字节对拍解决：该 JSON 就是 d 的压缩加密前输入；k 是 X25519 公钥，s 是会话随机值。相邻栈字符串不是额外的明文上传参数，也不能据此把网络接口定义为固定的 96 字节结构。

旧笔记保留在 `artifacts/emu_out/gid/glm_capture/previous-request-notes.md`，仅作为历史证据，不作为当前结论。
