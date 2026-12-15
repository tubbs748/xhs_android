# 每日关键词搜索监控（匿名会话 + 单窗口突发）

2026-12-15 落地。目标：每天固定时间用已闭合的协议链路对关键词做按时间排序的笔记搜索，
抓负面内容供人工复核。实现：`tools/anonymous_session.py`（会话引导）+
`tools/search_monitor.py`（分页搜索/解析）+ `tools/zuoyebang_report.py`（日报编排）。

## 流水线

```text
fresh Identity ──► cold_start_config GET (mode-0 → 406 → mode-4 challenge → 重试 200)
            ──► register  POST as:/api/v1/register/android  → data.g = gid
            ──► profile   POST as:/api/v1/profile/android   → uniform_id
            ──► activate  POST edith:/api/sns/v1/user/activate（恰好一次）→ sid/uid
            ──► 预热 TLS 连接上突发 v10/search/notes（time_descending，p1..p5）
```

- AS 集群两步（register/profile）按 x-mini-gid-layers.md：独立客户端，无 shield，
  `xy-common-params` + x-mini 四件套；编辑域三步带完整 shield/x-mini。
- 全流程单一 cookie 罐贯穿（与真机一致）；activate 表单/e 块/设备字段按
  gid-register-input.md 样本形状合成（服务端对合成字段宽容，x303-generator.md §8）。

## 会话窗口实测（2026-12-15，重要更新）

| 时间点 | 激活后业务请求结果 |
|---|---|
| 文档记录(12-02) | sid 约 25 分钟后被标记 |
| 12-15 稀疏测试 | 可用窗口 ≈ 激活后 1.5~25 秒（随机截止，p1 成功率 5/6） |
| 12-15 密集测试后 | **激活即死**（十几次注册/12 分钟后，IP 速度惩罚） |

结论：sid 生存窗口与注册频率负相关。设计上不依赖长窗口——

1. TLS 连接在会话引导前预热，激活后 5 页连发 ≤1 秒；
2. p1 即 -100 则整轮换新身份重试一次（`--attempts 2`）；
3. 每天只注册一个身份，避免触发速度惩罚。

`page_size` 上限 20：ps=100 服务端返回 code=0 但 items 空（已实测），
5 页 × 20 = 单次 100 笔记即为本工具的取数上限。

## 各文件

| 文件 | 作用 |
|---|---|
| `tools/anonymous_session.py` | 四步会话引导，产出 config.json/s.xml/cookies.txt |
| `tools/search_monitor.py` | 已有 sid 的分页搜索工具（长会话场景），笔记字段解析 |
| `tools/zuoyebang_report.py` | 日报编排：会话 + 突发搜索 + notes.json |

notes.json 的 note 字段：`note_id/title/desc/publish_ts_ms/liked_count/user_id/
nickname/link`（link 为带 xsec_token 的 explore 网页链，可直接打开）。

## 证据边界

- 按时间排序取值 `time_descending` 已被服务端接受且时间戳单调递减（首次突发样本）；
- 「窗口与注册频率负相关」为 12-15 单日观测，机制未做受控实验，勿当协议常数；
- 负面判定在消费端（LLM 例行任务）按标题/描述内容完成，本工具不做情感判断。
