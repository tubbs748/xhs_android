# GLM 模型使用体验

## Android 分析

- 在分析libtiny.so 中 glm-5.3-flash 在识别最简单的 ollvm 间接混淆上能力很弱，即使是告知模式和处理方式也无法成功清理，所以如果有ollvm混淆的函数 glm-5.3-flash 基本上就不可用了。

- glm-5.4 在相同的问题上也无法正确解决，并且写出了占用内存极高的python代码。