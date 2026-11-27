# x-mini-mua 分析入口

完整分层还原已移至 [x-mini-mua-layers.md](x-mini-mua-layers.md)，实现见 [xmini/mua.py](../algorithm/xmini/mua.py)。

原文只覆盖外层，并含“s 为签名”“A 使用标准 Base64”“B 为签名 blob”等未验证判断。新文档已用 X25519、原生封包对拍与真实密文解压结果修正这些结论，保留完整输入输出 hexdump 和继续分析边界。
