# x-mini-s1 逐层还原

已还原当前 `libtiny.so` 的完整计算链：**完整签名消息 + 小端计数器 → SHA-256 → 摘要分组置换及四种变换 → 44 字节明文 → AES-128-CBC → 两级 CRC32 → 标准 Base64**。实现见 [xmini/s1.py](../algorithm/xmini/s1.py)，AES 标准运算见 [crypto/aes.py](../algorithm/crypto/aes.py)，均只依赖 Python 标准库。

这里按与 [x-mini-sig](07-x-mini-sig-layers.md) 相同的方式，从最终输出往内拆层，并给出各层完整输入、运算、输出和证据。`x-mini-s1` 并不对最终 `x-mini-sig` 做二次加密；两者复用签名消息，随后走不同的计算路径。

样本 ELF SHA-256：`b5b85d7522c10f14e3a04dde9f621177c101ae9b64cf28ac149abd4bebdad483`。trace 为 `qbdi_20261126_104131_libtiny.so+0x186b28_1.txt`，索引 trace_id=`8cc5fa66-49fe-4201-ab6f-a9e9b2a4e7c0`，native 基址 `0x79baa02000`。native 地址均为 ELF 相对偏移，区间左闭右开；下文 guest PC 是该次进程的运行时字节码地址，不是 ELF 函数地址。

## Layer 1：62 字节封包 → Base64 请求头

标准 Base64 编码输入如下，全部 62 字节：

```text
0000  00 42 00 00 00 01 84 e0 56 8f 31 a5 c4 cf e5 c6
0010  51 2c 8e ee 2f 46 b0 c7 98 2e 8e 00 79 c5 fa 28
0020  34 20 11 8a 61 87 ac 30 cf 6c a5 fb 7b 13 3c 5b
0030  97 43 7d 84 d8 c3 63 b2 a7 32 16 16 ae e5
```

输出为 84 个 ASCII 字符，包含末尾 `=`，不含 C 字符串 NUL：

```text
AEIAAAABhOBWjzGlxM/lxlEsju4vRrDHmC6OAHnF+ig0IBGKYYesMM9spft7Ezxbl0N9hNjDY7KnMhYWruU=
```

| 包内偏移 | 长度 | 本次值 | 意义 |
|---|---:|---|---|
| `0x00` | 1 | `00` | 外层固定标记 |
| `0x01` | 4 | `42 00 00 00` | uint32 LE 计数器 `66`，与 `mua.c` 同源 |
| `0x05` | 1 | `01` | 内层固定版本字节 |
| `0x06` | 48 | `84 e0 … d8 c3` | AES-CBC 密文 |
| `0x36` | 4 | `63 b2 a7 32` | 明文 CRC32，大端存储 |
| `0x3A` | 4 | `16 16 ae e5` | 内层前 53 字节 CRC32，大端存储 |

正确边界为 **外层 5 字节 + 内层 57 字节**，内层为 `1 + 48 + 4 + 4`。旧文档把它描述为“6 字节头 + 56 字节密文”不准确；末尾 8 字节是校验值。

Base64 函数范围为 `[0x85146C, 0x8516D4)`。入口 trace 行 `10810442`：`X0=0x797c84d4e8`（输出）、`X1=0x78`（容量）、`X2=0x797c84d2d8`（输出长度指针）、`X3=0x797c84cfa0`（输入）、`X4=0x3E`（62 字节）。标准 alphabet 位于 `0x120160`；调用点 `0x84FDC0`。JNI `NewStringUTF` 行 `11664214` 的字符串与上述结果完全相同。

## Layer 2：完整消息 → SHA-256 → 32 字节输入摘要

```python
body_hex = hashlib.sha256(body).hexdigest().encode("ascii")
message = b"\n".join((method, path, raw_query, body_hex, x_mini_mua))
sha_input = message + struct.pack("<I", counter)
digest = hashlib.sha256(sha_input).digest()
```

`message` 与 x-mini-sig 的 SHA-256 输入逐字节相同。本次 method=`GET`，path=`/api/sns/v6/homefeed`，query 为原始 1,951 字节，body 为空，完整 mua 为 1,877 字节。query 保留原始顺序、大小写和百分号编码；mua 包含全部段及末尾点号。host、gid、s1 没有作为独立字段加入这条消息。

计数器追加的是 **4 个二进制字节 `42 00 00 00`**，不是字符串 `"66"`，也没有追加换行。长度由 `3919 = 0xF4F` 变成 `3923 = 0xF53`。

| 输入偏移 | 长度 | 内容 |
|---:|---:|---|
| 0 | 3 | method |
| 3 | 1 | `0A` |
| 4 | 20 | path |
| 24 | 1 | `0A` |
| 25 | 1951 | raw query |
| 1976 | 1 | `0A` |
| 1977 | 64 | 小写 ASCII SHA256(body) |
| 2041 | 1 | `0A` |
| 2042 | 1877 | 完整 x-mini-mua |
| 3919 | 4 | uint32 LE counter |

证据：native 封装入口 `0x84E2EC`，行 `2327433` 的 `X0=0x7bbf3f0550`、`X1=3919`；该缓冲区恢复出的内容与 sig 的完整消息相同。随后复制消息，在行 `2328956 / 2328964 / 2328973 / 2329001` 写入追加的四字节。wrapper `0x83B7B0` 入口行 `2329235` 接收 `X1=0x7bbf63fa20`、`X2=3923`。一次性摘要处理范围 `[0x842E3C, 0x843034)`，产物写入 `0x797c84cb80`，再在行 `2503024–2503028` 复制到 guest 线性内存 `0x799b0ece18`。

输出全部 32 字节：

```text
bf 5e ef b2 c6 ac 42 e7 1f e2 03 ed 2c 9d 53 8d
40 97 10 60 65 48 1a 58 61 c3 2a 26 07 1c 70 88
```

即 `bf5eefb2c6ac42e71fe203ed2c9d538d4097106065481a5861c32a26071c7088`，与 `hashlib.sha256(message + b"\x42\0\0\0")` 相同。**这一层没有 sig 的首字节 bit7 置位，也没有 sig 的 GF(2⁸) MATRIX 后处理。**

### 完整输入 hexdump

以下为上述复制与追加逻辑恢复出的全部 3,923 字节，无省略；最后有效偏移 `0xF52`。原始文件见 [input3923.bin](../artifacts/emu_out/s1/input3923.bin)，可移植测试保留了 [追加计数器前的完整消息](../harness/fixtures/xmini_s1_message.bin)。

```text
0000  47 45 54 0a 2f 61 70 69 2f 73 6e 73 2f 76 36 2f  GET./api/sns/v6/
0010  68 6f 6d 65 66 65 65 64 0a 6f 69 64 3d 68 6f 6d  homefeed.oid=hom
0020  65 66 65 65 64 5f 72 65 63 6f 6d 6d 65 6e 64 26  efeed_recommend&
0030  63 75 72 73 6f 72 5f 73 63 6f 72 65 3d 26 67 65  cursor_score=&ge
0040  6f 3d 65 79 4a 73 59 58 52 70 64 48 56 6b 5a 53  o=eyJsYXRpdHVkZS
0050  49 36 4d 43 34 77 4d 44 41 77 4d 44 41 73 49 6d  I6MC4wMDAwMDAsIm
0060  78 76 62 6d 64 70 64 48 56 6b 5a 53 49 36 4d 43  xvbmdpdHVkZSI6MC
0070  34 77 4d 44 41 77 4d 44 42 39 25 30 41 26 74 72  4wMDAwMDB9%0A&tr
0080  61 63 65 5f 69 64 3d 65 36 32 37 34 32 35 37 2d  ace_id=e6274257-
0090  63 61 36 36 2d 33 33 38 34 2d 39 39 62 62 2d 62  ca66-3384-99bb-b
00a0  61 64 62 36 33 37 38 37 65 66 34 26 6e 6f 74 65  adb63787ef4&note
00b0  5f 69 6e 64 65 78 3d 30 26 72 65 61 6c 5f 6e 6f  _index=0&real_no
00c0  74 65 5f 69 6e 64 65 78 3d 30 26 72 65 66 72 65  te_index=0&refre
00d0  73 68 5f 74 79 70 65 3d 31 26 6c 61 73 74 5f 72  sh_type=1&last_r
00e0  65 66 72 65 73 68 5f 74 79 70 65 3d 33 26 63 6c  efresh_type=3&cl
00f0  69 65 6e 74 5f 76 6f 6c 75 6d 65 3d 30 2e 30 30  ient_volume=0.00
0100  26 6b 6e 6f 77 6e 5f 73 69 67 6e 61 6c 3d 25 37  &known_signal=%7
0110  42 25 32 32 73 65 73 73 69 6f 6e 5f 69 64 25 32  B%22session_id%2
0120  32 25 33 41 25 32 32 65 32 63 32 61 33 37 61 33  2%3A%22e2c2a37a3
0130  33 61 66 34 39 32 32 61 33 61 31 61 31 35 65 61  3af4922a3a1a15ea
0140  63 38 36 38 65 39 35 2d 30 30 30 25 32 32 25 32  c868e95-000%22%2
0150  43 25 32 32 68 70 5f 63 6f 6e 25 32 32 25 33 41  C%22hp_con%22%3A
0160  30 25 32 43 25 32 32 68 70 5f 74 79 70 65 25 32  0%2C%22hp_type%2
0170  32 25 33 41 30 25 32 43 25 32 32 6d 5f 61 63 74  2%3A0%2C%22m_act
0180  69 76 65 25 32 32 25 33 41 30 25 32 43 25 32 32  ive%22%3A0%2C%22
0190  64 65 76 69 63 65 5f 6c 65 76 65 6c 25 32 32 25  device_level%22%
01a0  33 41 34 25 32 43 25 32 32 64 65 76 69 63 65 5f  3A4%2C%22device_
01b0  6d 6f 64 65 6c 25 32 32 25 33 41 25 32 32 50 69  model%22%3A%22Pi
01c0  78 65 6c 25 32 30 34 25 32 32 25 32 43 25 32 32  xel%204%22%2C%22
01d0  6e 71 65 5f 6c 65 76 65 6c 25 32 32 25 33 41 34  nqe_level%22%3A4
01e0  25 32 43 25 32 32 62 72 69 67 68 74 6e 65 73 73  %2C%22brightness
01f0  25 32 32 25 33 41 32 37 25 32 43 25 32 32 62 61  %22%3A27%2C%22ba
0200  74 74 65 72 79 25 32 32 25 33 41 39 34 25 32 43  ttery%22%3A94%2C
0210  25 32 32 70 6f 77 65 72 5f 73 61 76 65 5f 6d 6f  %22power_save_mo
0220  64 65 25 32 32 25 33 41 66 61 6c 73 65 25 32 43  de%22%3Afalse%2C
0230  25 32 32 6e 6f 74 69 66 69 63 61 74 69 6f 6e 5f  %22notification_
0240  65 6e 61 62 6c 65 25 32 32 25 33 41 74 72 75 65  enable%22%3Atrue
0250  25 32 43 25 32 32 76 6f 6c 75 6d 65 25 32 32 25  %2C%22volume%22%
0260  33 41 30 2e 30 25 32 43 25 32 32 69 31 38 6e 25  3A0.0%2C%22i18n%
0270  32 32 25 33 41 25 37 42 25 32 32 72 65 67 69 6f  22%3A%7B%22regio
0280  6e 25 32 32 25 33 41 25 32 32 43 4e 25 32 32 25  n%22%3A%22CN%22%
0290  32 43 25 32 32 74 69 6d 65 7a 6f 6e 65 25 32 32  2C%22timezone%22
02a0  25 33 41 25 32 32 41 73 69 61 25 32 46 53 68 61  %3A%22Asia%2FSha
02b0  6e 67 68 61 69 25 32 32 25 37 44 25 32 43 25 32  nghai%22%7D%2C%2
02c0  32 72 65 71 5f 69 6e 74 65 72 76 61 6c 5f 69 6e  2req_interval_in
02d0  66 6f 25 32 32 25 33 41 25 37 42 25 32 32 72 65  fo%22%3A%7B%22re
02e0  71 5f 69 64 25 32 32 25 33 41 25 32 32 32 68 37  q_id%22%3A%222h7
02f0  66 6f 75 34 78 31 69 77 63 69 78 79 72 7a 75 6d  fou4x1iwcixyrzum
0300  68 65 25 32 32 25 32 43 25 32 32 72 65 71 5f 74  he%22%2C%22req_t
0310  73 25 32 32 25 33 41 31 37 39 35 36 36 30 38 36  s%22%3A179566086
0320  39 38 31 36 25 32 43 25 32 32 64 77 65 6c 6c 5f  9816%2C%22dwell_
0330  64 75 72 25 32 32 25 33 41 32 31 35 37 36 25 32  dur%22%3A21576%2
0340  43 25 32 32 6e 6f 74 65 73 25 32 32 25 33 41 25  C%22notes%22%3A%
0350  32 32 25 32 32 25 37 44 25 32 43 25 32 32 73 5f  22%22%7D%2C%22s_
0360  63 6f 64 65 25 32 32 25 33 41 31 25 32 43 25 32  code%22%3A1%2C%2
0370  32 69 32 38 64 25 32 32 25 33 41 31 25 32 43 25  2i28d%22%3A1%2C%
0380  32 32 66 69 6e 25 32 32 25 33 41 30 25 32 43 25  22fin%22%3A0%2C%
0390  32 32 66 63 6e 25 32 32 25 33 41 30 25 32 43 25  22fcn%22%3A0%2C%
03a0  32 32 66 76 69 6e 25 32 32 25 33 41 30 25 32 43  22fvin%22%3A0%2C
03b0  25 32 32 66 76 63 6e 25 32 32 25 33 41 30 25 32  %22fvcn%22%3A0%2
03c0  43 25 32 32 73 63 6e 74 25 32 32 25 33 41 30 25  C%22scnt%22%3A0%
03d0  32 43 25 32 32 68 5f 73 74 61 74 75 73 25 32 32  2C%22h_status%22
03e0  25 33 41 25 37 42 25 32 32 68 5f 61 63 25 32 32  %3A%7B%22h_ac%22
03f0  25 33 41 25 32 32 53 25 32 32 25 32 43 25 32 32  %3A%22S%22%2C%22
0400  63 6f 6e 25 32 32 25 33 41 31 2e 30 25 32 43 25  con%22%3A1.0%2C%
0410  32 32 74 69 6d 65 5f 61 77 61 79 5f 66 72 6f 6d  22time_away_from
0420  5f 6e 6f 77 25 32 32 25 33 41 33 34 35 25 32 43  _now%22%3A345%2C
0430  25 32 32 74 72 69 67 67 65 72 25 32 32 25 33 41  %22trigger%22%3A
0440  25 32 32 66 6f 72 63 65 5f 72 65 71 75 65 73 74  %22force_request
0450  25 32 32 25 37 44 25 32 43 25 32 32 75 67 5f 75  %22%7D%2C%22ug_u
0460  73 65 72 25 32 32 25 33 41 25 37 42 25 32 32 64  ser%22%3A%7B%22d
0470  69 66 66 5f 61 63 74 5f 74 69 6d 65 25 32 32 25  iff_act_time%22%
0480  33 41 30 25 32 43 25 32 32 66 69 72 73 74 5f 6d  3A0%2C%22first_m
0490  66 5f 74 69 6d 65 25 32 32 25 33 41 30 25 32 43  f_time%22%3A0%2C
04a0  25 32 32 6c 61 73 74 5f 61 63 74 5f 74 69 6d 65  %22last_act_time
04b0  25 32 32 25 33 41 30 25 32 43 25 32 32 72 65 67  %22%3A0%2C%22reg
04c0  5f 74 69 6d 65 25 32 32 25 33 41 30 25 32 43 25  _time%22%3A0%2C%
04d0  32 32 75 73 65 72 5f 74 79 70 65 73 25 32 32 25  22user_types%22%
04e0  33 41 25 35 42 25 35 44 25 37 44 25 32 43 25 32  3A%5B%5D%7D%2C%2
04f0  32 75 67 5f 64 65 76 69 63 65 25 32 32 25 33 41  2ug_device%22%3A
0500  25 37 42 25 32 32 64 65 76 69 63 65 5f 74 79 70  %7B%22device_typ
0510  65 73 25 32 32 25 33 41 25 35 42 32 30 31 25 35  es%22%3A%5B201%5
0520  44 25 32 43 25 32 32 6c 61 73 74 5f 61 63 74 5f  D%2C%22last_act_
0530  74 69 6d 65 25 32 32 25 33 41 31 37 39 35 36 32  time%22%3A179562
0540  32 34 30 30 30 30 30 25 32 43 25 32 32 72 65 67  2400000%2C%22reg
0550  5f 74 69 6d 65 25 32 32 25 33 41 30 25 37 44 25  _time%22%3A0%7D%
0560  37 44 26 75 6e 72 65 61 64 5f 62 65 67 69 6e 5f  7D&unread_begin_
0570  6e 6f 74 65 5f 69 64 3d 36 61 66 39 39 36 32 38  note_id=6af99628
0580  30 30 30 30 30 30 30 30 32 61 30 31 31 39 63 33  000000002a0119c3
0590  26 75 6e 72 65 61 64 5f 65 6e 64 5f 6e 6f 74 65  &unread_end_note
05a0  5f 69 64 3d 36 62 30 33 66 31 33 64 30 30 30 30  _id=6b03f13d0000
05b0  30 30 30 30 31 66 30 31 35 38 33 61 26 75 6e 72  00001f01583a&unr
05c0  65 61 64 5f 6e 6f 74 65 5f 63 6f 75 6e 74 3d 38  ead_note_count=8
05d0  26 70 72 65 76 69 65 77 5f 61 64 3d 26 70 72 65  &preview_ad=&pre
05e0  76 69 65 77 5f 74 79 70 65 3d 26 6c 6f 61 64 65  view_type=&loade
05f0  64 5f 61 64 3d 25 37 42 25 32 32 61 64 5f 65 78  d_ad=%7B%22ad_ex
0600  74 72 61 5f 69 6e 66 6f 25 32 32 25 33 41 25 32  tra_info%22%3A%2
0610  32 25 37 42 25 35 43 25 32 32 6c 61 73 74 5f 69  2%7B%5C%22last_i
0620  6d 70 72 65 73 73 69 6f 6e 5f 61 64 5f 69 64 25  mpression_ad_id%
0630  35 43 25 32 32 25 33 41 25 35 43 25 32 32 25 35  5C%22%3A%5C%22%5
0640  43 25 32 32 25 32 43 25 35 43 25 32 32 6c 6f 61  C%22%2C%5C%22loa
0650  64 65 64 5f 61 64 5f 63 6f 75 6e 74 25 35 43 25  ded_ad_count%5C%
0660  32 32 25 33 41 25 35 43 25 32 32 30 25 35 43 25  22%3A%5C%220%5C%
0670  32 32 25 37 44 25 32 32 25 32 43 25 32 32 61 64  22%7D%22%2C%22ad
0680  73 5f 69 64 5f 6c 69 73 74 25 32 32 25 33 41 25  s_id_list%22%3A%
0690  35 42 25 35 44 25 32 43 25 32 32 6c 6f 61 64 65  5B%5D%2C%22loade
06a0  64 5f 61 64 5f 70 6f 73 5f 6c 69 73 74 25 32 32  d_ad_pos_list%22
06b0  25 33 41 25 35 42 25 35 44 25 32 43 25 32 32 6c  %3A%5B%5D%2C%22l
06c0  6f 61 64 65 64 5f 61 64 5f 72 65 61 6c 5f 70 6f  oaded_ad_real_po
06d0  73 5f 6c 69 73 74 25 32 32 25 33 41 25 35 42 25  s_list%22%3A%5B%
06e0  35 44 25 37 44 26 68 6f 6d 65 5f 61 64 73 5f 69  5D%7D&home_ads_i
06f0  64 3d 26 66 65 65 64 5f 6f 61 69 64 3d 26 75 73  d=&feed_oaid=&us
0700  65 72 5f 61 63 74 69 6f 6e 3d 30 26 70 65 72 73  er_action=0&pers
0710  6f 6e 61 6c 69 7a 61 74 69 6f 6e 3d 31 26 69 73  onalization=1&is
0720  5f 62 72 65 61 6b 5f 64 6f 77 6e 3d 30 26 6f 72  _break_down=0&or
0730  69 65 6e 74 61 74 69 6f 6e 3d 70 6f 72 74 72 61  ientation=portra
0740  69 74 26 6c 61 73 74 5f 63 61 72 64 5f 70 6f 73  it&last_card_pos
0750  69 74 69 6f 6e 3d 2d 31 26 6c 61 73 74 5f 6c 69  ition=-1&last_li
0760  76 65 5f 70 6f 73 69 74 69 6f 6e 3d 2d 31 26 6c  ve_position=-1&l
0770  61 73 74 5f 6c 69 76 65 5f 69 64 3d 26 65 6e 61  ast_live_id=&ena
0780  62 6c 65 5f 6c 69 76 65 5f 73 68 6f 6f 74 69 6e  ble_live_shootin
0790  67 3d 66 61 6c 73 65 26 65 6e 61 62 6c 65 5f 6c  g=false&enable_l
07a0  6f 63 61 74 69 6f 6e 5f 70 65 72 6d 69 73 73 69  ocation_permissi
07b0  6f 6e 3d 66 61 6c 73 65 0a 65 33 62 30 63 34 34  on=false.e3b0c44
07c0  32 39 38 66 63 31 63 31 34 39 61 66 62 66 34 63  298fc1c149afbf4c
07d0  38 39 39 36 66 62 39 32 34 32 37 61 65 34 31 65  8996fb92427ae41e
07e0  34 36 34 39 62 39 33 34 63 61 34 39 35 39 39 31  4649b934ca495991
07f0  62 37 38 35 32 62 38 35 35 0a 65 79 4a 68 49 6a  b7852b855.eyJhIj
0800  6f 69 52 55 4e 47 51 55 46 47 4d 44 45 69 4c 43  oiRUNGQUFGMDEiLC
0810  4a 6a 49 6a 6f 32 4e 69 77 69 61 79 49 36 49 6a  JjIjo2NiwiayI6Ij
0820  49 79 4d 6a 51 33 4d 54 46 68 4e 54 4a 6b 4d 32  IyMjQ3MTFhNTJkM2
0830  49 35 4e 44 63 32 59 7a 67 30 4d 6d 46 6a 4d 44  I5NDc2Yzg0MmFjMD
0840  64 6b 59 54 55 35 4d 6d 59 79 4e 7a 49 77 4e 54  dkYTU5MmYyNzIwNT
0850  4d 35 4e 54 6b 35 4e 32 4a 6c 4f 44 41 31 59 6a  M5NTk5N2JlODA1Yj
0860  55 30 4e 44 49 34 59 57 56 6a 4d 54 4d 7a 4f 47  U0NDI4YWVjMTMzOG
0870  55 77 4e 47 51 69 4c 43 4a 77 49 6a 6f 69 59 53  UwNGQiLCJwIjoiYS
0880  49 73 49 6e 4d 69 4f 69 49 31 4d 54 6c 6d 59 6d  IsInMiOiI1MTlmYm
0890  45 35 4e 54 51 31 59 7a 64 6a 4e 7a 55 33 59 7a  E5NTQ1YzdjNzU3Yz
08a0  6b 33 4f 54 51 35 4d 6d 59 31 4f 44 68 6a 4e 57  k3OTQ5MmY1ODhjNW
08b0  5a 6d 5a 47 49 31 4e 32 55 77 4f 47 59 30 4f 54  ZmZGI1N2UwOGY0OT
08c0  59 31 5a 44 64 6c 5a 54 41 34 59 54 49 30 4f 54  Y1ZDdlZTA4YTI0OT
08d0  56 68 4d 47 49 79 4d 54 45 78 4d 54 68 6c 4f 44  VhMGIyMTExMThlOD
08e0  4e 6c 5a 6d 52 69 4f 47 45 35 59 54 49 79 4e 44  NlZmRiOGE5YTIyND
08f0  59 78 4e 44 67 30 4f 47 59 35 4e 57 55 31 4d 6d  YxNDg0OGY5NWU1Mm
0900  5a 69 59 6a 51 78 4e 32 4a 6c 4d 44 5a 6d 4e 57  ZiYjQxN2JlMDZmNW
0910  59 7a 59 57 46 6b 4e 32 46 69 4d 32 4d 7a 5a 57  YzYWFkN2FiM2MzZW
0920  4a 6a 4f 44 52 6a 5a 47 51 77 5a 6a 56 69 5a 44  JjODRjZGQwZjViZD
0930  45 7a 4e 53 49 73 49 6e 51 69 4f 6e 73 69 59 79  EzNSIsInQiOnsiYy
0940  49 36 4e 7a 59 73 49 6d 51 69 4f 6a 51 73 49 6d  I6NzYsImQiOjQsIm
0950  59 69 4f 6a 41 73 49 6e 4d 69 4f 6a 51 77 4f 54  YiOjAsInMiOjQwOT
0960  67 73 49 6e 51 69 4f 6a 67 79 4e 54 63 78 4c 43  gsInQiOjgyNTcxLC
0970  4a 30 64 43 49 36 57 7a 46 64 66 53 77 69 64 53  J0dCI6WzFdfSwidS
0980  49 36 49 6a 41 77 4d 44 41 77 4d 44 41 77 4e 6d  I6IjAwMDAwMDAwNm
0990  46 6c 4e 57 51 32 59 57 59 30 4d 57 51 7a 4d 57  FlNWQ2YWY0MWQzMW
09a0  52 6a 4f 57 45 30 4d 54 42 68 59 7a 68 6c 59 6a  RjOWE0MTBhYzhlYj
09b0  51 7a 4d 47 45 32 4f 47 4d 69 4c 43 4a 32 49 6a  QzMGE2OGMiLCJ2Ij
09c0  6f 69 4d 69 34 78 4d 43 34 31 49 6e 30 2e 4d 49  oiMi4xMC41In0.MI
09d0  39 68 39 39 4b 49 53 66 59 37 34 38 41 74 30 7a  9h99KISfY748At0z
09e0  64 35 4a 36 6f 70 61 6a 5f 45 4c 74 37 31 4b 78  d5J6opaj_ELt71Kx
09f0  78 58 58 71 59 30 32 6e 68 72 32 31 63 6f 4b 59  xXXqY02nhr21coKY
0a00  77 4f 4c 42 6d 56 32 33 37 76 49 39 56 37 48 30  wOLBmV237vI9V7H0
0a10  6b 57 68 37 2d 53 6d 6b 54 38 38 63 71 76 79 67  kWh7-SmkT88cqvyg
0a20  5f 44 66 6e 79 54 4b 58 69 31 56 34 7a 43 76 54  _DfnyTKXi1V4zCvT
0a30  76 63 67 51 43 61 66 49 36 39 72 70 51 47 48 33  vcgQCafI69rpQGH3
0a40  66 2d 66 5a 2d 50 49 69 4f 66 54 33 6c 44 39 47  f-fZ-PIiOfT3lD9G
0a50  79 45 37 32 4e 39 7a 4d 35 45 6c 70 37 51 69 59  yE72N9zM5Elp7QiY
0a60  63 4a 71 6e 6f 43 42 59 55 65 34 6e 63 56 74 49  cJqnoCBYUe4ncVtI
0a70  38 52 53 73 73 4c 44 4e 7a 64 33 42 54 4c 73 44  8RSssLDNzd3BTLsD
0a80  77 5f 76 68 59 6c 56 33 56 77 67 37 76 6d 78 69  w_vhYlV3Vwg7vmxi
0a90  78 34 71 54 35 55 38 5f 52 64 49 70 79 46 50 54  x4qT5U8_RdIpyFPT
0aa0  7a 64 33 6e 6f 73 2d 36 59 76 43 30 33 56 58 38  zd3nos-6YvC03VX8
0ab0  6b 61 79 33 30 34 59 5f 71 4e 5f 77 64 31 70 44  kay304Y_qN_wd1pD
0ac0  75 43 57 38 64 56 62 79 49 66 75 35 64 37 56 37  uCW8dVbyIfu5d7V7
0ad0  49 6d 30 6c 6c 51 66 38 5f 72 37 6d 4f 67 45 37  Im0llQf8_r7mOgE7
0ae0  2d 78 30 42 6c 7a 45 46 30 69 58 2d 6b 57 6f 6f  -x0BlzEF0iX-kWoo
0af0  58 72 71 35 57 4b 43 59 38 47 58 56 5a 37 68 6b  Xrq5WKCY8GXVZ7hk
0b00  68 6e 42 52 50 49 7a 69 51 6e 49 6a 57 32 45 36  hnBRPIziQnIjW2E6
0b10  6a 66 44 73 4e 34 6b 33 49 4b 4b 4c 2d 74 58 32  jfDsN4k3IKKL-tX2
0b20  68 44 4a 6b 59 61 66 33 63 6e 57 66 37 71 59 41  hDJkYaf3cnWf7qYA
0b30  41 52 61 79 77 62 63 43 6f 54 62 67 77 7a 4c 5f  ARaywbcCoTbgwzL_
0b40  37 75 54 74 43 73 52 33 6f 78 61 7a 48 72 59 55  7uTtCsR3oxazHrYU
0b50  52 43 76 6e 36 5a 73 63 58 39 47 4a 75 47 45 5f  RCvn6ZscX9GJuGE_
0b60  61 43 58 78 5a 32 69 57 44 73 48 79 59 75 33 4c  aCXxZ2iWDsHyYu3L
0b70  33 39 6b 36 58 35 56 38 69 4d 73 35 67 35 4d 78  39k6X5V8iMs5g5Mx
0b80  43 4b 6d 30 70 34 73 67 6d 50 30 51 52 77 4d 47  CKm0p4sgmP0QRwMG
0b90  30 4d 58 4b 49 68 64 48 46 52 4a 74 43 42 58 56  0MXKIhdHFRJtCBXV
0ba0  61 33 71 41 65 59 65 69 33 69 33 50 32 61 44 53  a3qAeYei3i3P2aDS
0bb0  4c 38 78 34 6d 45 6d 50 4a 49 4a 44 4e 65 6e 57  L8x4mEmPJIJDNenW
0bc0  33 48 66 42 47 61 65 66 59 62 58 67 78 70 49 31  3HfBGaefYbXgxpI1
0bd0  46 6f 47 36 39 78 75 6e 33 51 4a 6e 78 2d 42 4e  FoG69xun3QJnx-BN
0be0  6c 66 6c 62 6a 54 66 42 37 6d 50 46 46 5f 36 73  lflbjTfB7mPFF_6s
0bf0  58 33 30 79 71 32 47 61 64 45 4e 6f 4b 71 6f 66  X30yq2GadENoKqof
0c00  6a 48 44 4f 45 50 76 6e 6e 49 4e 58 64 75 43 50  jHDOEPvnnINXduCP
0c10  6e 72 73 43 7a 30 68 41 72 7a 50 48 76 5a 52 4f  nrsCz0hArzPHvZRO
0c20  63 6f 6e 4e 77 48 52 39 73 45 46 70 4f 6d 6d 74  conNwHR9sEFpOmmt
0c30  6e 7a 54 71 30 52 6f 6d 64 6b 52 4d 67 6b 56 63  nzTq0RomdkRMgkVc
0c40  2d 72 67 72 6f 41 4b 31 6e 4c 50 39 6f 51 58 38  -rgroAK1nLP9oQX8
0c50  58 39 33 47 56 56 33 32 59 63 43 67 4d 55 77 4c  X93GVV32YcCgMUwL
0c60  64 49 6d 49 4f 78 57 36 32 76 4d 4a 4c 72 66 72  dImIOxW62vMJLrfr
0c70  47 36 4c 4b 56 37 48 43 76 67 6e 51 6c 79 65 45  G6LKV7HCvgnQlyeE
0c80  39 77 50 78 55 7a 6a 38 6f 73 6b 6a 63 67 59 55  9wPxUzj8oskjcgYU
0c90  67 32 7a 30 74 2d 32 50 47 6c 77 4c 75 79 61 77  g2z0t-2PGlwLuyaw
0ca0  37 55 54 2d 4c 79 77 33 55 4d 62 54 48 36 37 78  7UT-Lyw3UMbTH67x
0cb0  7a 68 4c 56 4e 33 77 4e 35 59 79 36 53 2d 30 71  zhLVN3wN5Yy6S-0q
0cc0  38 4e 4a 30 64 56 30 6c 4c 65 50 4e 56 4f 65 32  8NJ0dV0lLePNVOe2
0cd0  4a 4b 71 63 4a 58 7a 53 46 43 34 36 31 31 78 64  JKqcJXzSFC4611xd
0ce0  38 38 5f 6a 61 63 63 57 50 65 74 70 6f 59 4a 5a  88_jaccWPetpoYJZ
0cf0  56 61 35 5f 37 6f 78 73 49 78 59 69 33 56 70 33  Va5_7oxsIxYi3Vp3
0d00  4c 42 73 64 68 44 75 54 76 6f 69 2d 50 34 4e 47  LBsdhDuTvoi-P4NG
0d10  73 72 32 5a 53 39 35 62 34 34 6d 4a 79 6e 64 79  sr2ZS95b44mJyndy
0d20  5f 34 39 67 58 56 71 52 70 76 59 30 46 37 6e 4b  _49gXVqRpvY0F7nK
0d30  5f 58 64 6e 47 36 64 70 4d 55 33 6a 66 30 56 6d  _XdnG6dpMU3jf0Vm
0d40  4d 62 45 49 70 63 39 50 4c 50 49 71 63 62 65 56  MbEIpc9PLPIqcbeV
0d50  65 34 33 70 30 58 53 6c 34 44 74 2d 6a 59 48 7a  e43p0XSl4Dt-jYHz
0d60  2d 62 4b 74 54 53 59 4e 65 39 50 44 70 32 7a 38  -bKtTSYNe9PDp2z8
0d70  33 4b 71 34 71 72 6b 7a 71 4c 62 44 68 77 72 39  3Kq4qrkzqLbDhwr9
0d80  66 7a 58 49 62 43 5f 66 69 70 4d 4d 65 49 64 31  fzXIbC_fipMMeId1
0d90  4b 6a 51 70 46 38 33 4a 4e 70 6b 58 48 6a 70 2d  KjQpF83JNpkXHjp-
0da0  33 63 6c 42 68 70 65 56 5a 55 51 6d 50 74 52 42  3clBhpeVZUQmPtRB
0db0  34 46 69 72 57 64 6f 35 4d 6e 36 6f 4c 30 51 67  4FirWdo5Mn6oL0Qg
0dc0  71 6a 62 67 50 75 33 51 68 79 69 53 35 70 44 6c  qjbgPu3QhyiS5pDl
0dd0  6b 6a 71 30 72 53 79 64 45 79 59 54 70 51 4d 51  kjq0rSydEyYTpQMQ
0de0  70 5a 35 51 50 79 4a 4c 42 79 30 4c 2d 58 36 5f  pZ5QPyJLBy0L-X6_
0df0  77 69 71 74 75 30 6d 70 52 44 51 73 6d 2d 62 76  wiqtu0mpRDQsm-bv
0e00  61 6f 6f 57 65 35 53 63 45 6c 7a 61 2d 73 6b 4c  aooWe5ScElza-skL
0e10  6e 64 4d 47 33 6d 33 50 70 58 30 67 44 7a 4b 7a  ndMG3m3PpX0gDzKz
0e20  73 70 76 45 2d 4c 38 31 47 68 75 65 62 54 53 36  spvE-L81GhuebTS6
0e30  33 7a 41 71 65 78 61 52 62 45 6a 39 6d 53 77 43  3zAqexaRbEj9mSwC
0e40  57 38 4b 33 4e 63 65 72 52 58 56 31 45 77 4e 5a  W8K3NcerRXV1EwNZ
0e50  6e 45 49 4b 65 5f 54 4c 74 53 2d 30 7a 31 65 39  nEIKe_TLtS-0z1e9
0e60  7a 6c 33 4e 73 53 33 67 6b 72 2d 30 63 4b 46 2d  zl3NsS3gkr-0cKF-
0e70  65 65 52 76 57 31 76 6f 64 49 59 49 4f 56 4a 59  eeRvW1vodIYIOVJY
0e80  6b 35 61 58 58 66 76 6d 53 56 4b 58 72 33 71 68  k5aXXfvmSVKXr3qh
0e90  41 7a 41 7a 46 49 50 7a 39 6c 39 71 7a 76 4d 55  AzAzFIPz9l9qzvMU
0ea0  31 63 62 53 66 48 43 72 78 33 43 67 7a 4d 63 4d  1cbSfHCrx3CgzMcM
0eb0  75 77 6b 79 4d 70 48 43 39 4b 55 71 5f 48 57 57  uwkyMpHC9KUq_HWW
0ec0  68 5f 7a 61 41 72 35 6d 62 57 65 49 45 52 72 73  h_zaAr5mbWeIERrs
0ed0  42 6d 65 52 36 43 76 4d 30 4d 4d 6e 48 76 77 79  BmeR6CvM0MMnHvwy
0ee0  75 6a 66 42 4b 52 4b 72 76 58 45 62 55 55 6e 56  ujfBKRKrvXEbUUnV
0ef0  51 6e 57 6d 5a 75 75 65 45 67 37 49 4e 4f 36 36  QnWmZuueEg7INO66
0f00  52 78 36 7a 54 38 57 72 39 72 4c 44 70 71 32 63  Rx6zT8Wr9rLDpq2c
0f10  45 73 4e 7a 7a 33 4a 70 64 63 6b 56 5a 72 39 5f  EsNzz3JpdckVZr9_
0f20  78 39 64 46 4e 43 77 36 45 70 5a 78 41 4b 62 50  x9dFNCw6EpZxAKbP
0f30  51 64 5f 74 35 71 6f 35 66 41 53 34 4f 67 46 4c  Qd_t5qo5fAS4OgFL
0f40  47 61 66 77 78 70 38 78 65 64 73 2d 58 57 2e 42  Gafwxp8xeds-XW.B
0f50  00 00 00                                         ...
```

## Layer 3：32 字节摘要 → 44 字节明文

### 两组排列及随机数来源

先把摘要分成八个 4 字节块。初始排列不是自然顺序：

```text
P8 初始：2 4 1 6 7 3 8 5   线性内存偏移 0x4A0，8 个 LE uint32
P4 初始：2 1 3 4           线性内存偏移 0x4C0，4 个 LE uint32
```

分别执行一次 `srand(time(NULL))`，然后作从尾到头的 Fisher–Yates 洗牌：

```python
for i in range(len(p) - 1, 0, -1):
    j = rand() % (i + 1)
    p[i], p[j] = p[j], p[i]
```

P8 消费 7 次 rand，P4 重新播种后消费 3 次 rand。宿主 import 4 对应 `[0x78C520, 0x78C564)`，实际 `BL .time` / `BL .srand` 在 `0x78C538 / 0x78C53C`；import 5 对应 `[0x78C4AC, 0x78C4E4)`，`BL .rand` 在 `0x78C4C0`。

本次 rand 返回值（十六进制）为：

```text
P8: 691bd051 67e2fdd5 32c18365 58484525 6a9596a4 09bb4193 35a508e6
P4: 691bd051 67e2fdd5 32c18365
```

这与 Android libc 默认 BSD random 序列在种子 `1795660904` 下的结果完整吻合。实现 `permutations(seed8, seed4)` 使用 31 个状态字、滞后 31/3 的加法序列及初始化预热，还原这两次洗牌。它没有用 Python 的 `random.shuffle` 代替 libc。

本次结果：

```text
P8 = (7, 8, 6, 2, 3, 5, 1, 4)
P4 = (3, 4, 2, 1)
```

P8 的意义是“输出第 i 个 4 字节块取原摘要第 P8[i] 块”，编号从 1 开始。置换后完整 32 字节：

```text
61 c3 2a 26 07 1c 70 88 65 48 1a 58 c6 ac 42 e7
1f e2 03 ed 40 97 10 60 bf 5e ef b2 2c 9d 53 8d
```

随后切成四个 8 字节块；P4 为每个块选择变换类型，**不是再对四个块做一次搬移**。四种类型各使用一次。

### 四种 8 字节变换

以下所有元素按 byte 截断，`R(x) = ((x << 4) | (x >> 4)) & 0xFF` 表示交换高低 nibble。`CRCraw(data) = zlib.crc32(data) ^ 0xFFFFFFFF` 表示 IEEE CRC32 在最终异或之前的寄存器值，初值仍为 `0xFFFFFFFF`。

**类型 1：nibble 替换 → CRC → 整块 XOR。**

每个输入 byte 拆为高 nibble、低 nibble，顺序保持不变，按下表替换，形成 16 个值在 0–15 的字节：

```text
输入: 0 1 2 3 4 5 6 7 8 9 a b c d e f
输出: b 2 f 6 8 9 e 3 1 d 7 5 c a 0 4
```

取这 16 字节的 `CRCraw & 0xFF`，与原来的 8 字节逐字节 XOR。VM 先转十六进制 ASCII，再用 switch 替换字符，Python 直接索引 nibble 表是等价简化。CRC 输入是 16 个替换后的数值 byte，既不是原始块，也不是 16 个 ASCII 字符。

本次 `bf5eefb22c9d538d` → nibble 值 `05 04 09 00 00 04 05 0f 0f 0c 0d 0a 09 06 01 0a` → mask=`48` → `f716a7fa64d51bc5`。

该表来源于 guest `0x7c6f3f1C4A` 的 br_table 及其分支常量，不是对单个输出拟合。完整运行时字节码也已取回，覆盖 trace 未走过的六个 nibble 分支；其全部 8,576 个已观测字节与原 trace 相同。

**类型 2：先交换 nibble → CRC → 整块 XOR。**

```python
u = bytes(R(x) for x in block)
mask = CRCraw(u) & 0xFF
out = bytes(x ^ mask for x in u)
```

本次 `1fe203ed40971060` → `f12e30de04790106` → mask=`ea` → `1bc4da34ee93ebec`。

**类型 3：交叉 nibble 混合 → XOR → 部分字节交换 nibble。**

```python
mask = (((b[0] << 4) | (b[7] >> 4)) ^
        ((b[6] << 4) | (b[1] >> 4))) & 0xFF
u = [x ^ mask for x in b]
out = bytes(u[i] if i in (3, 5) else R(u[i]) for i in range(8))
```

本次 `61c32a26071c7088`，mask=`14`，输出 `577de332310846c9`。索引 3 和 5 保留 XOR 后的 byte，其余六个交换 nibble；索引从 0 开始。

**类型 4：固定常量 0xAE 与前两字节生成整块 XOR mask。**

```python
a = R(b[0] ^ 0xAE)
mask = a ^ R(a ^ b[1] ^ 0xAE) ^ 0xAE
out = bytes(x ^ mask for x in b)
```

本次 `65481a58c6ac42e7`，mask=`b7`，输出 `d2ffadef711bf550`。

四块结果按原位置拼接：

| 块 | 类型 | 输入 | 输出 |
|---:|---:|---|---|
| 0 | 3 | `61c32a26071c7088` | `577de332310846c9` |
| 1 | 4 | `65481a58c6ac42e7` | `d2ffadef711bf550` |
| 2 | 2 | `1fe203ed40971060` | `1bc4da34ee93ebec` |
| 3 | 1 | `bf5eefb22c9d538d` | `f716a7fa64d51bc5` |

### 明文封装

每两个排列元素用 `10*a+b` 压成一个 byte，**不是 BCD，也不是十六进制的 `a<<4|b`**。例如 `(7,8)` → 十进制 `78` → byte `0x4E`。

| 明文偏移 | 长度 | 语义 | 本次值 |
|---|---:|---|---|
| 0 | 4 | LE uint32 秒级时间戳 | `6a 9c 07 6b` = 1795660906 |
| 4 | 4 | P8 的四个十进制配对值 | `4e 3e 23 0e` = 78,62,35,14 |
| 8 | 2 | 宿主 import 8 返回值低 16 位，LE | `00 00` |
| 10 | 32 | 上述四块变换输出 | `57 7d … 1b c5` |
| 42 | 2 | P4 的两个十进制配对值 | `22 15` = 34,21 |

import 7 是时间函数 `[0x78C638, 0x78C674)`；import 8 是 `[0x78C72C, 0x78C764)`，本构建实现固定返回 0。实现因此明确写入两个零，不将它们猜成设备检测结果。

完整 44 字节明文：

```text
0000  6a 9c 07 6b 4e 3e 23 0e 00 00 57 7d e3 32 31 08
0010  46 c9 d2 ff ad ef 71 1b f5 50 1b c4 da 34 ee 93
0020  eb ec f7 16 a7 fa 64 d5 1b c5 22 15
```

注意：offset 4–7 是排列描述，不是毫秒/纳秒；offset 8–9 是固定状态值，不是随机数；32 字节变换区从 offset 10 开始。

## Layer 4：44 字节明文 → AES-CBC、CRC32 → 内层封包

### AES 的算法、参数与表来源

```text
算法: AES-128-CBC
key ASCII: xiaohongshu20247
key hex:   7869616f686f6e677368753230323437
IV:        6e2052fb01f05fd238ad54534bd00831
padding:   PKCS#7，44 字节后追加 04 04 04 04
```

这不是因为密文长度恰为 16 的倍数而猜测 AES。guest 线性内存 `0x960` 存放 16 字节 IV，`0x970` 起存放 `176 × 256 = 45,056` 字节的轮表。前 160 张表满足：

```text
table[r][i][x] = AES_SBOX[x XOR q[r][i]]     r = 0..9
```

最后 16 张表满足：

```text
table[10][i][x] = x XOR q[10][i]
```

每张表在三个分组上各有一次实际 lookup。先用 528 对 trace 输入/输出恢复候选 q，前 160 张表的 output XOR bias 全为 0；再取另一次进程的完整表，验证全部 45,056 字节。q 是经过 **ShiftRows 后按行排列** 的轮密钥；撤销 ShiftRows，再从 row-major 转成 AES column-major，得到标准 176 字节 AES key schedule，r=10 只需转置。

Python 等价排列公式，标准 round key 为 `rk`：

```python
q = bytes(rk[4*((col+row) % 4)+row] for row in range(4) for col in range(4))  # r<10
q = bytes(rk[4*col+row] for row in range(4) for col in range(4))              # r=10
```

标准轮密钥完整值：

```text
 0 7869616f686f6e677368753230323437
 1 5a71fb6b321e950c4176e03e7144d409
 2 4339fac871276fc430518ffa41155bf3
 3 1e00f74b6f27988f5f7617751e634c86
 4 ed29b339820e2bb6dd783cc3c31b7045
 5 5278dd17d076f6a10d0eca62ce15ba27
 6 2b8c119cfbfae73df6f42d5f38e19778
 7 9304ad9b68fe4aa69e0a67f9a6ebf081
 8 fa88a1bf9276eb190c7c8ce0aa977c61
 9 69984e13fbeea50af79229ea5d05558b
10 3464735fcf8ad6553818ffbf651daa34
```

guest 使用这些带密钥的表，结合 ShiftRows、MixColumns 和 CBC 链接，实现标准 AES。第一块先 XOR IV，之后各块 XOR 前一块密文。Python 可以直接执行标准 AES，不需要携带 45KB 运行时表。

独立验证脚本 [verify_s1_tables.py](../artifacts/scripts/verify_s1_tables.py) 从 key 扩展出轮密钥并重建整表，报告见 [aes_table_verification.json](../artifacts/emu_out/s1/aes_table_verification.json)。只读内存恢复的代码和表分别有 [代码来源](../artifacts/emu_out/s1/live_code_manifest.json)、[表来源](../artifacts/emu_out/s1/live_tables_manifest.json)；没有对 app 注入新代码或为此发送业务请求。

参数在当前构建的 trace、另一个已运行进程和已有 46 个请求上保持一致。它们是本构建已证实的固定参数，不是从当前 mua 会话 key 派生；尚未据此推广到其他 app 版本。

完整 48 字节 AES 输出，OpenSSL 独立复算完全相同：

```text
84 e0 56 8f 31 a5 c4 cf e5 c6 51 2c 8e ee 2f 46
b0 c7 98 2e 8e 00 79 c5 fa 28 34 20 11 8a 61 87
ac 30 cf 6c a5 fb 7b 13 3c 5b 97 43 7d 84 d8 c3
```

### 两个 CRC 的覆盖范围

两个都使用标准 IEEE CRC32，反射多项式 `0xEDB88320`、初始寄存器 `0xFFFFFFFF`、最终 XOR `0xFFFFFFFF`，可直接调用 `zlib.crc32`。它们与 Layer 3 类型 1/2 使用的“最终 XOR 前的低字节”有所区别。

```python
plain_crc = struct.pack(">I", zlib.crc32(plaintext))       # 44 字节，不含 padding
inner = b"\x01" + ciphertext + plain_crc                 # 53 字节
packet_crc = struct.pack(">I", zlib.crc32(inner))
packet = b"\x00" + struct.pack("<I", counter) + inner + packet_crc
```

本次 `CRC32(plaintext)=0x63B2A732`，`CRC32(inner)=0x1616AEE5`。packet_crc 覆盖内层版本、48 字节密文和明文 CRC，不覆盖外层 `00 + counter`，也不覆盖自身。计数器虽然不在该 CRC 的覆盖范围，已经进入 Layer 2 的 SHA-256 输入。

## 函数范围与执行定位

### Native 范围

| 角色 | ELF 范围 | 证据用途 |
|---|---|---|
| s1 外层封装 | `[0x84E2EC, 0x8505F4)` | 追加计数器、调用 guest 包装、拼外层及 Base64 |
| host → guest 包装 | `[0x83B7B0, 0x83E264)` | 摘要计算、复制 32 字节到线性内存、取回 57 字节 |
| 一次性摘要处理 | `[0x842E3C, 0x843034)` | 3923 字节消息 → SHA-256 32 字节 |
| srand(time) 宿主 | `[0x78C520, 0x78C564)` | import 4 |
| rand 宿主 | `[0x78C4AC, 0x78C4E4)` | import 5 |
| time 宿主 | `[0x78C638, 0x78C674)` | import 7 |
| 返回 0 的宿主 | `[0x78C72C, 0x78C764)` | import 8 |
| Base64 | `[0x85146C, 0x8516D4)` | 62 → 84 字节 |

### Guest 范围

完整主函数代码为 `[0x7c6f3f1573, 0x7c6f3f26AB)`；AES-CBC 函数为 `[0x7c6f3f26B0, 0x7c6f3f3770)`。中间 5 字节不计入任一函数指令体。导出的 [运行时代码](../artifacts/emu_out/s1/live_code_7c6f4315b3.bin) 来自另一进程地址 `0x7c6f4315b3`，长度 8,701；文件偏移 0 对应本 trace 的 `0x7c6f3f1573`，AES 函数从文件偏移 `0x113D` 开始。

| 主函数内区域 | 作用 |
|---|---|
| `0x…15BD–0x…1887` 附近 | 初始化和洗牌 P8/P4、边界检查 |
| `0x…1887–0x…19CA` 附近 | 摘要八个 4 字节块置换 |
| `0x…1A0D–0x…1F6E` | 类型 1：nibble 表、CRCraw、XOR |
| `0x…1F6F–0x…207A` | 类型 3：交叉 nibble 混合 |
| `0x…207B–0x…214D` | 类型 4：0xAE 混合 |
| `0x…2156–0x…2351` | 类型 2：交换 nibble、CRCraw、XOR |
| `0x…2365–0x…243E` | 时间、排列描述和 44 字节明文构造 |
| `0x…244C` 起的 CRC 循环及后续 | 明文 CRC、AES 调用、内层封装及封包 CRC |

表中分支区域用于导航，不表示独立函数，也不把常量或 block/end 边界误认成 native 函数。逐项访存证据见 [vm_memory.json](../artifacts/emu_out/s1/vm_memory.json)，执行序列见 [vm_dispatch.json](../artifacts/emu_out/s1/vm_dispatch.json)。

三个 AES 密文块最终写入行分别为 `5448578–5451353`、`8085140–8087915`、`10722112–10724887`；guest 输出缓冲区 `0x799b086750` 最终得到 57 字节，之后复制回 native `0x797c84d020`。外层 `00` 与四字节 counter 在 `10809995–10810008` 写入，随后复制 guest 的 57 字节。

### 对旧 VM opcode 说明的修正

本次追踪完整算法，确认此前按 handler 局部形状给出的几个标签不成立：

| opcode | 正确语义 | 直接证据 |
|---|---|---|
| `0x60` | call，LEB function index | index 4/5/7/8 分别到上述宿主，index 6 为 memcpy |
| `0x6F` | br_table | 8 块选择、4 种变换选择、55 项 ASCII 分支表 |
| `0x80` | br，LEB label depth | 各变换结束后跳到当前函数内公共循环尾；未返回 native caller |
| `0x32` | i32 drop | memcpy/memset 返回值后的 `SUB X23,#4`；与 local.get 的 post-increment push 对照 |
| `0x13` | i64.load | 初始化排列时一次读取相邻两个 uint32，共 8 字节 |
| `0x89` | i32.load | CRC 表和排列元素的 4 字节读取 |

`0x6F` handler 中出现 malloc/free 是构建/释放分支表辅助结构，不能据此把 guest opcode 标成“调用 native”。这些修正同步到 [VM 结构文档](08-libtiny-vm-structure.md)；未执行变体仍需独立核实，撤销“39/39 语义全部闭环”的笼统表述。

## Python 使用与验证

已知原始请求字段、计数器、两次播种时间及最终记录时间时：

```python
from algorithm.xmini.s1 import x_mini_s1, permutations

p8, p4 = permutations(seed8=1795660904, seed4=1795660904)
header = x_mini_s1(
    method, path, raw_query, body, x_mini_mua,
    counter=66, seconds=1795660906, perm8=p8, perm4=p4,
)
```

这些参数是本次对拍值，不能作为新请求的固定常量。函数也允许直接传入观测到的 P8/P4，避免把平台随机数或其他线程对 libc RNG 的使用隐藏在算法中。`seconds` 是明文的第三次 time 调用结果；前两次 time 是分别给 P8/P4 播种的值。被 QBDI 放慢的本次调用跨了秒，不能用 `1795660906` 替代 `1795660904`。

`permutations` 支持非负 31 位种子，复现默认 libc RNG 且假设期间没有其他 RNG 调用。已有 46 条历史输出中，44 条可直接由明文秒数生成同样的两组排列，另 2 条不相同；这些日志未记录两次 srand 的实际种子，不能区分跨秒和共享 RNG 干扰。**API 明确保留排列参数，全部封包运算并不依赖这个假设。**

离线完整对拍，不需要设备、IDA、trace 数据库或第三方 Python 包：

```bash
python3 -m unittest harness.test_xmini_s1 -v
```

验证范围：

- [固定向量](../harness/fixtures/xmini_s1_vectors.json) 包含此前 46 个实际输出和本次 trace，共 47 组。AES 密文、明文 CRC、封包 CRC、长度与编码边界全部吻合。
- 其中此前 24 个请求有完整 URL/body，先用 x-mini-sig 核对消息拼接，再由消息与 counter 算摘要；加上本次 trace，共 25 组摘要到 44 字节明文逐字节相同，四种变换均覆盖。另 22 条输入因旧日志截断不作完整输入链的通过依据。
- 本次 3919 字节消息经追加 counter、SHA、四变换、AES、CRC、Base64，最终字符串完整一致。
- AES 实现通过已知 AES-CBC 首块向量，以及 12 种长度的 OpenSSL 独立对拍，包含空输入、块边界与本协议的 44 字节。
- 运行时 45,056 字节轮表与标准 AES 重建整表相同；另一进程取回的字节码与 trace 中 8,576 个已观测字节相同。

结论限定在该 ELF 构建。实现计算给定 `x-mini-mua` 的 s1，不替代 mua 自身的生成或 app 的会话状态管理；没有声称服务端对任意新构造请求的接受行为。
