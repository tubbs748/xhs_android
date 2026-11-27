# x-mini-sig 逐层还原

已把 SHA-256 层闭环为**完整输入字节 → 标准 SHA-256 → 32 字节原始摘要**。前 16 字节后处理也已恢复为“首字节 bit7 置 1 + 固定 GF(2⁸) 矩阵变换”，再 hex 编码为 x-mini-sig；后处理不属于 SHA-256，不能把最终请求头直接当作原始哈希输出。

样本 trace：`artifacts/qtrace/qbdi_20261126_104131_libtiny.so+0x186b28_1.txt`，物理行号到 11,667,664。索引为 `artifacts/qtrace/trace_mcp/trace.duckdb`，trace_id=`8cc5fa66-49fe-4201-ab6f-a9e9b2a4e7c0`，libtiny 基址=`0x79BAA02000`。以下函数范围均为左闭右开区间，偏移相对 libtiny。

## Layer 1：最终 32 字节结果转为请求头

```text
输入（经后处理的 32 字节）@0x797c84d940：
38b9db7ad349350047f935eeb8e24624b28bdbedcd82ffe66e1fe4b03348e230

函数：bytesToHex / sub_50C2E4，范围 [0x50C2E4, 0x50C3EC)
实参：X0=输入指针，X1=32，X8=返回 std::string 对象地址

输出（64 字节小写 ASCII）@0x7abf48a4d0：
38b9db7ad349350047f935eeb8e24624b28bdbedcd82ffe66e1fe4b03348e230
```

本次执行行 11657434–11659919，第一笔输入读取在 11657574，64 字符写入在 11657601–11659894，JNI `NewStringUTF` 在 11665149，与实际 x-mini-sig 逐字节相同。没有额外截断或 Base64 编码。

## Layer 2：完整输入 → SHA-256 → 原始输出

### 输入的确切拼接方式

```python
body_digest_hex = hashlib.sha256(body_bytes).hexdigest().encode("ascii")
message = b"\n".join([
    method_bytes,
    path_bytes,
    raw_query_bytes,
    body_digest_hex,
    x_mini_mua_bytes,
])
raw_digest = hashlib.sha256(message).digest()
```

本次实参：method=`GET`，path=`/api/sns/v6/homefeed`，body 为空。query 是 JNI 输入的原始 1,951 字节字符串，保留原顺序、转义和大小写；不做 URL decode、排序或 JSON 重序列化。最后一项是**完整 1,877 字节 x-mini-mua 请求头**，包含其两个点号及末尾点号，不是只取第一个 Base64 JSON 段。

`host=rec.xiaohongshu.com` 虽是 JNI command 的输入，**没有作为这一层的独立 update 项**。本次没有将 x-mini-gid/x-mini-s1 作为独立项拼入该消息；不排除上游生成 mua 时存在其他依赖。消息没有末尾换行，长度不含 C 字符串 NUL。

九次 update 的完整边界如下，全部针对 ctx=`0x797c84d960`：

| 消息偏移 | 长度 | 输入 | 源地址 | BL 地址 | update 入口行 / 返回调用方行 |
|---:|---:|---|---|---|---|
| 0 | 3 | `GET` | `0x797c850ab1` | `0x29F40C` | 10846191 / 10846948 |
| 3 | 1 | `0A` 换行 | `0x79bab11272` | `0x29F42C` | 10846956 / 10847820 |
| 4 | 20 | `/api/sns/v6/homefeed` | `0x797c850a71` | `0x29F44C` | 10847828 / 10848746 |
| 24 | 1 | `0A` | 同上换行地址 | `0x29F460` | 10848751 / 10849614 |
| 25 | 1,951 | 原始 query | `0x7b8f3fd5f0` | `0x29F480` | 10849622 / 11236324 |
| 1976 | 1 | `0A` | 同上换行地址 | `0x29F494` | 11236329 / 11237192 |
| 1977 | 64 | 小写 ASCII `SHA256(body)` | `0x7abf49fe90` | `0x29F4D4` | 11237208 / 11251025 |
| 2041 | 1 | `0A` | 同上换行地址 | `0x29F4F4` | 11251033 / 11251896 |
| 2042 | 1,877 | 完整 `x-mini-mua` | `0x7b8f45d100` | `0x29F534` | 11251912 / 11638529 |
| 合计 | **3,919** | 5 个字段和 4 个换行 | — | — | — |

可直接用于复算的[完整输入文件](../artifacts/emu_out/sig_layer2/round2_input.bin)已导出，不以省略号代替真实消息。独立分段及每次读取证据由 [sha256_recovery.json](../artifacts/emu_out/sig_layer2/sha256_recovery.json) 索引。原始 query 位于 [part04](../artifacts/emu_out/sig_layer2/round2_part04.bin)，完整 mua 位于 [part08](../artifacts/emu_out/sig_layer2/round2_part08.bin)。

字段语义不依赖猜测：method/path/query 与 JNI `GetStringUTFChars` 行 3309/3650/3884 逐字节相同，最后一项与 JNI `NewStringUTF` 行 11663279 的 x-mini-mua 逐字节相同。

### 完整输入 hexdump

以下为实际送入第二轮 SHA-256 的全部 **3,919 字节（`0xF4F`）**，无省略。左侧是消息内偏移，中间是原始字节，右侧只是可打印 ASCII 预览；换行 `0A` 在预览列显示为 `.`。最后有效字节偏移为 `0xF4E`，最后一个字节 `2E` 是 x-mini-mua 自带的末尾点号。没有另外附加 LF 或 NUL。

```text
00000000  47 45 54 0a 2f 61 70 69  2f 73 6e 73 2f 76 36 2f  |GET./api/sns/v6/|
00000010  68 6f 6d 65 66 65 65 64  0a 6f 69 64 3d 68 6f 6d  |homefeed.oid=hom|
00000020  65 66 65 65 64 5f 72 65  63 6f 6d 6d 65 6e 64 26  |efeed_recommend&|
00000030  63 75 72 73 6f 72 5f 73  63 6f 72 65 3d 26 67 65  |cursor_score=&ge|
00000040  6f 3d 65 79 4a 73 59 58  52 70 64 48 56 6b 5a 53  |o=eyJsYXRpdHVkZS|
00000050  49 36 4d 43 34 77 4d 44  41 77 4d 44 41 73 49 6d  |I6MC4wMDAwMDAsIm|
00000060  78 76 62 6d 64 70 64 48  56 6b 5a 53 49 36 4d 43  |xvbmdpdHVkZSI6MC|
00000070  34 77 4d 44 41 77 4d 44  42 39 25 30 41 26 74 72  |4wMDAwMDB9%0A&tr|
00000080  61 63 65 5f 69 64 3d 65  36 32 37 34 32 35 37 2d  |ace_id=e6274257-|
00000090  63 61 36 36 2d 33 33 38  34 2d 39 39 62 62 2d 62  |ca66-3384-99bb-b|
000000a0  61 64 62 36 33 37 38 37  65 66 34 26 6e 6f 74 65  |adb63787ef4&note|
000000b0  5f 69 6e 64 65 78 3d 30  26 72 65 61 6c 5f 6e 6f  |_index=0&real_no|
000000c0  74 65 5f 69 6e 64 65 78  3d 30 26 72 65 66 72 65  |te_index=0&refre|
000000d0  73 68 5f 74 79 70 65 3d  31 26 6c 61 73 74 5f 72  |sh_type=1&last_r|
000000e0  65 66 72 65 73 68 5f 74  79 70 65 3d 33 26 63 6c  |efresh_type=3&cl|
000000f0  69 65 6e 74 5f 76 6f 6c  75 6d 65 3d 30 2e 30 30  |ient_volume=0.00|
00000100  26 6b 6e 6f 77 6e 5f 73  69 67 6e 61 6c 3d 25 37  |&known_signal=%7|
00000110  42 25 32 32 73 65 73 73  69 6f 6e 5f 69 64 25 32  |B%22session_id%2|
00000120  32 25 33 41 25 32 32 65  32 63 32 61 33 37 61 33  |2%3A%22e2c2a37a3|
00000130  33 61 66 34 39 32 32 61  33 61 31 61 31 35 65 61  |3af4922a3a1a15ea|
00000140  63 38 36 38 65 39 35 2d  30 30 30 25 32 32 25 32  |c868e95-000%22%2|
00000150  43 25 32 32 68 70 5f 63  6f 6e 25 32 32 25 33 41  |C%22hp_con%22%3A|
00000160  30 25 32 43 25 32 32 68  70 5f 74 79 70 65 25 32  |0%2C%22hp_type%2|
00000170  32 25 33 41 30 25 32 43  25 32 32 6d 5f 61 63 74  |2%3A0%2C%22m_act|
00000180  69 76 65 25 32 32 25 33  41 30 25 32 43 25 32 32  |ive%22%3A0%2C%22|
00000190  64 65 76 69 63 65 5f 6c  65 76 65 6c 25 32 32 25  |device_level%22%|
000001a0  33 41 34 25 32 43 25 32  32 64 65 76 69 63 65 5f  |3A4%2C%22device_|
000001b0  6d 6f 64 65 6c 25 32 32  25 33 41 25 32 32 50 69  |model%22%3A%22Pi|
000001c0  78 65 6c 25 32 30 34 25  32 32 25 32 43 25 32 32  |xel%204%22%2C%22|
000001d0  6e 71 65 5f 6c 65 76 65  6c 25 32 32 25 33 41 34  |nqe_level%22%3A4|
000001e0  25 32 43 25 32 32 62 72  69 67 68 74 6e 65 73 73  |%2C%22brightness|
000001f0  25 32 32 25 33 41 32 37  25 32 43 25 32 32 62 61  |%22%3A27%2C%22ba|
00000200  74 74 65 72 79 25 32 32  25 33 41 39 34 25 32 43  |ttery%22%3A94%2C|
00000210  25 32 32 70 6f 77 65 72  5f 73 61 76 65 5f 6d 6f  |%22power_save_mo|
00000220  64 65 25 32 32 25 33 41  66 61 6c 73 65 25 32 43  |de%22%3Afalse%2C|
00000230  25 32 32 6e 6f 74 69 66  69 63 61 74 69 6f 6e 5f  |%22notification_|
00000240  65 6e 61 62 6c 65 25 32  32 25 33 41 74 72 75 65  |enable%22%3Atrue|
00000250  25 32 43 25 32 32 76 6f  6c 75 6d 65 25 32 32 25  |%2C%22volume%22%|
00000260  33 41 30 2e 30 25 32 43  25 32 32 69 31 38 6e 25  |3A0.0%2C%22i18n%|
00000270  32 32 25 33 41 25 37 42  25 32 32 72 65 67 69 6f  |22%3A%7B%22regio|
00000280  6e 25 32 32 25 33 41 25  32 32 43 4e 25 32 32 25  |n%22%3A%22CN%22%|
00000290  32 43 25 32 32 74 69 6d  65 7a 6f 6e 65 25 32 32  |2C%22timezone%22|
000002a0  25 33 41 25 32 32 41 73  69 61 25 32 46 53 68 61  |%3A%22Asia%2FSha|
000002b0  6e 67 68 61 69 25 32 32  25 37 44 25 32 43 25 32  |nghai%22%7D%2C%2|
000002c0  32 72 65 71 5f 69 6e 74  65 72 76 61 6c 5f 69 6e  |2req_interval_in|
000002d0  66 6f 25 32 32 25 33 41  25 37 42 25 32 32 72 65  |fo%22%3A%7B%22re|
000002e0  71 5f 69 64 25 32 32 25  33 41 25 32 32 32 68 37  |q_id%22%3A%222h7|
000002f0  66 6f 75 34 78 31 69 77  63 69 78 79 72 7a 75 6d  |fou4x1iwcixyrzum|
00000300  68 65 25 32 32 25 32 43  25 32 32 72 65 71 5f 74  |he%22%2C%22req_t|
00000310  73 25 32 32 25 33 41 31  37 39 35 36 36 30 38 36  |s%22%3A179566086|
00000320  39 38 31 36 25 32 43 25  32 32 64 77 65 6c 6c 5f  |9816%2C%22dwell_|
00000330  64 75 72 25 32 32 25 33  41 32 31 35 37 36 25 32  |dur%22%3A21576%2|
00000340  43 25 32 32 6e 6f 74 65  73 25 32 32 25 33 41 25  |C%22notes%22%3A%|
00000350  32 32 25 32 32 25 37 44  25 32 43 25 32 32 73 5f  |22%22%7D%2C%22s_|
00000360  63 6f 64 65 25 32 32 25  33 41 31 25 32 43 25 32  |code%22%3A1%2C%2|
00000370  32 69 32 38 64 25 32 32  25 33 41 31 25 32 43 25  |2i28d%22%3A1%2C%|
00000380  32 32 66 69 6e 25 32 32  25 33 41 30 25 32 43 25  |22fin%22%3A0%2C%|
00000390  32 32 66 63 6e 25 32 32  25 33 41 30 25 32 43 25  |22fcn%22%3A0%2C%|
000003a0  32 32 66 76 69 6e 25 32  32 25 33 41 30 25 32 43  |22fvin%22%3A0%2C|
000003b0  25 32 32 66 76 63 6e 25  32 32 25 33 41 30 25 32  |%22fvcn%22%3A0%2|
000003c0  43 25 32 32 73 63 6e 74  25 32 32 25 33 41 30 25  |C%22scnt%22%3A0%|
000003d0  32 43 25 32 32 68 5f 73  74 61 74 75 73 25 32 32  |2C%22h_status%22|
000003e0  25 33 41 25 37 42 25 32  32 68 5f 61 63 25 32 32  |%3A%7B%22h_ac%22|
000003f0  25 33 41 25 32 32 53 25  32 32 25 32 43 25 32 32  |%3A%22S%22%2C%22|
00000400  63 6f 6e 25 32 32 25 33  41 31 2e 30 25 32 43 25  |con%22%3A1.0%2C%|
00000410  32 32 74 69 6d 65 5f 61  77 61 79 5f 66 72 6f 6d  |22time_away_from|
00000420  5f 6e 6f 77 25 32 32 25  33 41 33 34 35 25 32 43  |_now%22%3A345%2C|
00000430  25 32 32 74 72 69 67 67  65 72 25 32 32 25 33 41  |%22trigger%22%3A|
00000440  25 32 32 66 6f 72 63 65  5f 72 65 71 75 65 73 74  |%22force_request|
00000450  25 32 32 25 37 44 25 32  43 25 32 32 75 67 5f 75  |%22%7D%2C%22ug_u|
00000460  73 65 72 25 32 32 25 33  41 25 37 42 25 32 32 64  |ser%22%3A%7B%22d|
00000470  69 66 66 5f 61 63 74 5f  74 69 6d 65 25 32 32 25  |iff_act_time%22%|
00000480  33 41 30 25 32 43 25 32  32 66 69 72 73 74 5f 6d  |3A0%2C%22first_m|
00000490  66 5f 74 69 6d 65 25 32  32 25 33 41 30 25 32 43  |f_time%22%3A0%2C|
000004a0  25 32 32 6c 61 73 74 5f  61 63 74 5f 74 69 6d 65  |%22last_act_time|
000004b0  25 32 32 25 33 41 30 25  32 43 25 32 32 72 65 67  |%22%3A0%2C%22reg|
000004c0  5f 74 69 6d 65 25 32 32  25 33 41 30 25 32 43 25  |_time%22%3A0%2C%|
000004d0  32 32 75 73 65 72 5f 74  79 70 65 73 25 32 32 25  |22user_types%22%|
000004e0  33 41 25 35 42 25 35 44  25 37 44 25 32 43 25 32  |3A%5B%5D%7D%2C%2|
000004f0  32 75 67 5f 64 65 76 69  63 65 25 32 32 25 33 41  |2ug_device%22%3A|
00000500  25 37 42 25 32 32 64 65  76 69 63 65 5f 74 79 70  |%7B%22device_typ|
00000510  65 73 25 32 32 25 33 41  25 35 42 32 30 31 25 35  |es%22%3A%5B201%5|
00000520  44 25 32 43 25 32 32 6c  61 73 74 5f 61 63 74 5f  |D%2C%22last_act_|
00000530  74 69 6d 65 25 32 32 25  33 41 31 37 39 35 36 32  |time%22%3A179562|
00000540  32 34 30 30 30 30 30 25  32 43 25 32 32 72 65 67  |2400000%2C%22reg|
00000550  5f 74 69 6d 65 25 32 32  25 33 41 30 25 37 44 25  |_time%22%3A0%7D%|
00000560  37 44 26 75 6e 72 65 61  64 5f 62 65 67 69 6e 5f  |7D&unread_begin_|
00000570  6e 6f 74 65 5f 69 64 3d  36 61 66 39 39 36 32 38  |note_id=6af99628|
00000580  30 30 30 30 30 30 30 30  32 61 30 31 31 39 63 33  |000000002a0119c3|
00000590  26 75 6e 72 65 61 64 5f  65 6e 64 5f 6e 6f 74 65  |&unread_end_note|
000005a0  5f 69 64 3d 36 62 30 33  66 31 33 64 30 30 30 30  |_id=6b03f13d0000|
000005b0  30 30 30 30 31 66 30 31  35 38 33 61 26 75 6e 72  |00001f01583a&unr|
000005c0  65 61 64 5f 6e 6f 74 65  5f 63 6f 75 6e 74 3d 38  |ead_note_count=8|
000005d0  26 70 72 65 76 69 65 77  5f 61 64 3d 26 70 72 65  |&preview_ad=&pre|
000005e0  76 69 65 77 5f 74 79 70  65 3d 26 6c 6f 61 64 65  |view_type=&loade|
000005f0  64 5f 61 64 3d 25 37 42  25 32 32 61 64 5f 65 78  |d_ad=%7B%22ad_ex|
00000600  74 72 61 5f 69 6e 66 6f  25 32 32 25 33 41 25 32  |tra_info%22%3A%2|
00000610  32 25 37 42 25 35 43 25  32 32 6c 61 73 74 5f 69  |2%7B%5C%22last_i|
00000620  6d 70 72 65 73 73 69 6f  6e 5f 61 64 5f 69 64 25  |mpression_ad_id%|
00000630  35 43 25 32 32 25 33 41  25 35 43 25 32 32 25 35  |5C%22%3A%5C%22%5|
00000640  43 25 32 32 25 32 43 25  35 43 25 32 32 6c 6f 61  |C%22%2C%5C%22loa|
00000650  64 65 64 5f 61 64 5f 63  6f 75 6e 74 25 35 43 25  |ded_ad_count%5C%|
00000660  32 32 25 33 41 25 35 43  25 32 32 30 25 35 43 25  |22%3A%5C%220%5C%|
00000670  32 32 25 37 44 25 32 32  25 32 43 25 32 32 61 64  |22%7D%22%2C%22ad|
00000680  73 5f 69 64 5f 6c 69 73  74 25 32 32 25 33 41 25  |s_id_list%22%3A%|
00000690  35 42 25 35 44 25 32 43  25 32 32 6c 6f 61 64 65  |5B%5D%2C%22loade|
000006a0  64 5f 61 64 5f 70 6f 73  5f 6c 69 73 74 25 32 32  |d_ad_pos_list%22|
000006b0  25 33 41 25 35 42 25 35  44 25 32 43 25 32 32 6c  |%3A%5B%5D%2C%22l|
000006c0  6f 61 64 65 64 5f 61 64  5f 72 65 61 6c 5f 70 6f  |oaded_ad_real_po|
000006d0  73 5f 6c 69 73 74 25 32  32 25 33 41 25 35 42 25  |s_list%22%3A%5B%|
000006e0  35 44 25 37 44 26 68 6f  6d 65 5f 61 64 73 5f 69  |5D%7D&home_ads_i|
000006f0  64 3d 26 66 65 65 64 5f  6f 61 69 64 3d 26 75 73  |d=&feed_oaid=&us|
00000700  65 72 5f 61 63 74 69 6f  6e 3d 30 26 70 65 72 73  |er_action=0&pers|
00000710  6f 6e 61 6c 69 7a 61 74  69 6f 6e 3d 31 26 69 73  |onalization=1&is|
00000720  5f 62 72 65 61 6b 5f 64  6f 77 6e 3d 30 26 6f 72  |_break_down=0&or|
00000730  69 65 6e 74 61 74 69 6f  6e 3d 70 6f 72 74 72 61  |ientation=portra|
00000740  69 74 26 6c 61 73 74 5f  63 61 72 64 5f 70 6f 73  |it&last_card_pos|
00000750  69 74 69 6f 6e 3d 2d 31  26 6c 61 73 74 5f 6c 69  |ition=-1&last_li|
00000760  76 65 5f 70 6f 73 69 74  69 6f 6e 3d 2d 31 26 6c  |ve_position=-1&l|
00000770  61 73 74 5f 6c 69 76 65  5f 69 64 3d 26 65 6e 61  |ast_live_id=&ena|
00000780  62 6c 65 5f 6c 69 76 65  5f 73 68 6f 6f 74 69 6e  |ble_live_shootin|
00000790  67 3d 66 61 6c 73 65 26  65 6e 61 62 6c 65 5f 6c  |g=false&enable_l|
000007a0  6f 63 61 74 69 6f 6e 5f  70 65 72 6d 69 73 73 69  |ocation_permissi|
000007b0  6f 6e 3d 66 61 6c 73 65  0a 65 33 62 30 63 34 34  |on=false.e3b0c44|
000007c0  32 39 38 66 63 31 63 31  34 39 61 66 62 66 34 63  |298fc1c149afbf4c|
000007d0  38 39 39 36 66 62 39 32  34 32 37 61 65 34 31 65  |8996fb92427ae41e|
000007e0  34 36 34 39 62 39 33 34  63 61 34 39 35 39 39 31  |4649b934ca495991|
000007f0  62 37 38 35 32 62 38 35  35 0a 65 79 4a 68 49 6a  |b7852b855.eyJhIj|
00000800  6f 69 52 55 4e 47 51 55  46 47 4d 44 45 69 4c 43  |oiRUNGQUFGMDEiLC|
00000810  4a 6a 49 6a 6f 32 4e 69  77 69 61 79 49 36 49 6a  |JjIjo2NiwiayI6Ij|
00000820  49 79 4d 6a 51 33 4d 54  46 68 4e 54 4a 6b 4d 32  |IyMjQ3MTFhNTJkM2|
00000830  49 35 4e 44 63 32 59 7a  67 30 4d 6d 46 6a 4d 44  |I5NDc2Yzg0MmFjMD|
00000840  64 6b 59 54 55 35 4d 6d  59 79 4e 7a 49 77 4e 54  |dkYTU5MmYyNzIwNT|
00000850  4d 35 4e 54 6b 35 4e 32  4a 6c 4f 44 41 31 59 6a  |M5NTk5N2JlODA1Yj|
00000860  55 30 4e 44 49 34 59 57  56 6a 4d 54 4d 7a 4f 47  |U0NDI4YWVjMTMzOG|
00000870  55 77 4e 47 51 69 4c 43  4a 77 49 6a 6f 69 59 53  |UwNGQiLCJwIjoiYS|
00000880  49 73 49 6e 4d 69 4f 69  49 31 4d 54 6c 6d 59 6d  |IsInMiOiI1MTlmYm|
00000890  45 35 4e 54 51 31 59 7a  64 6a 4e 7a 55 33 59 7a  |E5NTQ1YzdjNzU3Yz|
000008a0  6b 33 4f 54 51 35 4d 6d  59 31 4f 44 68 6a 4e 57  |k3OTQ5MmY1ODhjNW|
000008b0  5a 6d 5a 47 49 31 4e 32  55 77 4f 47 59 30 4f 54  |ZmZGI1N2UwOGY0OT|
000008c0  59 31 5a 44 64 6c 5a 54  41 34 59 54 49 30 4f 54  |Y1ZDdlZTA4YTI0OT|
000008d0  56 68 4d 47 49 79 4d 54  45 78 4d 54 68 6c 4f 44  |VhMGIyMTExMThlOD|
000008e0  4e 6c 5a 6d 52 69 4f 47  45 35 59 54 49 79 4e 44  |NlZmRiOGE5YTIyND|
000008f0  59 78 4e 44 67 30 4f 47  59 35 4e 57 55 31 4d 6d  |YxNDg0OGY5NWU1Mm|
00000900  5a 69 59 6a 51 78 4e 32  4a 6c 4d 44 5a 6d 4e 57  |ZiYjQxN2JlMDZmNW|
00000910  59 7a 59 57 46 6b 4e 32  46 69 4d 32 4d 7a 5a 57  |YzYWFkN2FiM2MzZW|
00000920  4a 6a 4f 44 52 6a 5a 47  51 77 5a 6a 56 69 5a 44  |JjODRjZGQwZjViZD|
00000930  45 7a 4e 53 49 73 49 6e  51 69 4f 6e 73 69 59 79  |EzNSIsInQiOnsiYy|
00000940  49 36 4e 7a 59 73 49 6d  51 69 4f 6a 51 73 49 6d  |I6NzYsImQiOjQsIm|
00000950  59 69 4f 6a 41 73 49 6e  4d 69 4f 6a 51 77 4f 54  |YiOjAsInMiOjQwOT|
00000960  67 73 49 6e 51 69 4f 6a  67 79 4e 54 63 78 4c 43  |gsInQiOjgyNTcxLC|
00000970  4a 30 64 43 49 36 57 7a  46 64 66 53 77 69 64 53  |J0dCI6WzFdfSwidS|
00000980  49 36 49 6a 41 77 4d 44  41 77 4d 44 41 77 4e 6d  |I6IjAwMDAwMDAwNm|
00000990  46 6c 4e 57 51 32 59 57  59 30 4d 57 51 7a 4d 57  |FlNWQ2YWY0MWQzMW|
000009a0  52 6a 4f 57 45 30 4d 54  42 68 59 7a 68 6c 59 6a  |RjOWE0MTBhYzhlYj|
000009b0  51 7a 4d 47 45 32 4f 47  4d 69 4c 43 4a 32 49 6a  |QzMGE2OGMiLCJ2Ij|
000009c0  6f 69 4d 69 34 78 4d 43  34 31 49 6e 30 2e 4d 49  |oiMi4xMC41In0.MI|
000009d0  39 68 39 39 4b 49 53 66  59 37 34 38 41 74 30 7a  |9h99KISfY748At0z|
000009e0  64 35 4a 36 6f 70 61 6a  5f 45 4c 74 37 31 4b 78  |d5J6opaj_ELt71Kx|
000009f0  78 58 58 71 59 30 32 6e  68 72 32 31 63 6f 4b 59  |xXXqY02nhr21coKY|
00000a00  77 4f 4c 42 6d 56 32 33  37 76 49 39 56 37 48 30  |wOLBmV237vI9V7H0|
00000a10  6b 57 68 37 2d 53 6d 6b  54 38 38 63 71 76 79 67  |kWh7-SmkT88cqvyg|
00000a20  5f 44 66 6e 79 54 4b 58  69 31 56 34 7a 43 76 54  |_DfnyTKXi1V4zCvT|
00000a30  76 63 67 51 43 61 66 49  36 39 72 70 51 47 48 33  |vcgQCafI69rpQGH3|
00000a40  66 2d 66 5a 2d 50 49 69  4f 66 54 33 6c 44 39 47  |f-fZ-PIiOfT3lD9G|
00000a50  79 45 37 32 4e 39 7a 4d  35 45 6c 70 37 51 69 59  |yE72N9zM5Elp7QiY|
00000a60  63 4a 71 6e 6f 43 42 59  55 65 34 6e 63 56 74 49  |cJqnoCBYUe4ncVtI|
00000a70  38 52 53 73 73 4c 44 4e  7a 64 33 42 54 4c 73 44  |8RSssLDNzd3BTLsD|
00000a80  77 5f 76 68 59 6c 56 33  56 77 67 37 76 6d 78 69  |w_vhYlV3Vwg7vmxi|
00000a90  78 34 71 54 35 55 38 5f  52 64 49 70 79 46 50 54  |x4qT5U8_RdIpyFPT|
00000aa0  7a 64 33 6e 6f 73 2d 36  59 76 43 30 33 56 58 38  |zd3nos-6YvC03VX8|
00000ab0  6b 61 79 33 30 34 59 5f  71 4e 5f 77 64 31 70 44  |kay304Y_qN_wd1pD|
00000ac0  75 43 57 38 64 56 62 79  49 66 75 35 64 37 56 37  |uCW8dVbyIfu5d7V7|
00000ad0  49 6d 30 6c 6c 51 66 38  5f 72 37 6d 4f 67 45 37  |Im0llQf8_r7mOgE7|
00000ae0  2d 78 30 42 6c 7a 45 46  30 69 58 2d 6b 57 6f 6f  |-x0BlzEF0iX-kWoo|
00000af0  58 72 71 35 57 4b 43 59  38 47 58 56 5a 37 68 6b  |Xrq5WKCY8GXVZ7hk|
00000b00  68 6e 42 52 50 49 7a 69  51 6e 49 6a 57 32 45 36  |hnBRPIziQnIjW2E6|
00000b10  6a 66 44 73 4e 34 6b 33  49 4b 4b 4c 2d 74 58 32  |jfDsN4k3IKKL-tX2|
00000b20  68 44 4a 6b 59 61 66 33  63 6e 57 66 37 71 59 41  |hDJkYaf3cnWf7qYA|
00000b30  41 52 61 79 77 62 63 43  6f 54 62 67 77 7a 4c 5f  |ARaywbcCoTbgwzL_|
00000b40  37 75 54 74 43 73 52 33  6f 78 61 7a 48 72 59 55  |7uTtCsR3oxazHrYU|
00000b50  52 43 76 6e 36 5a 73 63  58 39 47 4a 75 47 45 5f  |RCvn6ZscX9GJuGE_|
00000b60  61 43 58 78 5a 32 69 57  44 73 48 79 59 75 33 4c  |aCXxZ2iWDsHyYu3L|
00000b70  33 39 6b 36 58 35 56 38  69 4d 73 35 67 35 4d 78  |39k6X5V8iMs5g5Mx|
00000b80  43 4b 6d 30 70 34 73 67  6d 50 30 51 52 77 4d 47  |CKm0p4sgmP0QRwMG|
00000b90  30 4d 58 4b 49 68 64 48  46 52 4a 74 43 42 58 56  |0MXKIhdHFRJtCBXV|
00000ba0  61 33 71 41 65 59 65 69  33 69 33 50 32 61 44 53  |a3qAeYei3i3P2aDS|
00000bb0  4c 38 78 34 6d 45 6d 50  4a 49 4a 44 4e 65 6e 57  |L8x4mEmPJIJDNenW|
00000bc0  33 48 66 42 47 61 65 66  59 62 58 67 78 70 49 31  |3HfBGaefYbXgxpI1|
00000bd0  46 6f 47 36 39 78 75 6e  33 51 4a 6e 78 2d 42 4e  |FoG69xun3QJnx-BN|
00000be0  6c 66 6c 62 6a 54 66 42  37 6d 50 46 46 5f 36 73  |lflbjTfB7mPFF_6s|
00000bf0  58 33 30 79 71 32 47 61  64 45 4e 6f 4b 71 6f 66  |X30yq2GadENoKqof|
00000c00  6a 48 44 4f 45 50 76 6e  6e 49 4e 58 64 75 43 50  |jHDOEPvnnINXduCP|
00000c10  6e 72 73 43 7a 30 68 41  72 7a 50 48 76 5a 52 4f  |nrsCz0hArzPHvZRO|
00000c20  63 6f 6e 4e 77 48 52 39  73 45 46 70 4f 6d 6d 74  |conNwHR9sEFpOmmt|
00000c30  6e 7a 54 71 30 52 6f 6d  64 6b 52 4d 67 6b 56 63  |nzTq0RomdkRMgkVc|
00000c40  2d 72 67 72 6f 41 4b 31  6e 4c 50 39 6f 51 58 38  |-rgroAK1nLP9oQX8|
00000c50  58 39 33 47 56 56 33 32  59 63 43 67 4d 55 77 4c  |X93GVV32YcCgMUwL|
00000c60  64 49 6d 49 4f 78 57 36  32 76 4d 4a 4c 72 66 72  |dImIOxW62vMJLrfr|
00000c70  47 36 4c 4b 56 37 48 43  76 67 6e 51 6c 79 65 45  |G6LKV7HCvgnQlyeE|
00000c80  39 77 50 78 55 7a 6a 38  6f 73 6b 6a 63 67 59 55  |9wPxUzj8oskjcgYU|
00000c90  67 32 7a 30 74 2d 32 50  47 6c 77 4c 75 79 61 77  |g2z0t-2PGlwLuyaw|
00000ca0  37 55 54 2d 4c 79 77 33  55 4d 62 54 48 36 37 78  |7UT-Lyw3UMbTH67x|
00000cb0  7a 68 4c 56 4e 33 77 4e  35 59 79 36 53 2d 30 71  |zhLVN3wN5Yy6S-0q|
00000cc0  38 4e 4a 30 64 56 30 6c  4c 65 50 4e 56 4f 65 32  |8NJ0dV0lLePNVOe2|
00000cd0  4a 4b 71 63 4a 58 7a 53  46 43 34 36 31 31 78 64  |JKqcJXzSFC4611xd|
00000ce0  38 38 5f 6a 61 63 63 57  50 65 74 70 6f 59 4a 5a  |88_jaccWPetpoYJZ|
00000cf0  56 61 35 5f 37 6f 78 73  49 78 59 69 33 56 70 33  |Va5_7oxsIxYi3Vp3|
00000d00  4c 42 73 64 68 44 75 54  76 6f 69 2d 50 34 4e 47  |LBsdhDuTvoi-P4NG|
00000d10  73 72 32 5a 53 39 35 62  34 34 6d 4a 79 6e 64 79  |sr2ZS95b44mJyndy|
00000d20  5f 34 39 67 58 56 71 52  70 76 59 30 46 37 6e 4b  |_49gXVqRpvY0F7nK|
00000d30  5f 58 64 6e 47 36 64 70  4d 55 33 6a 66 30 56 6d  |_XdnG6dpMU3jf0Vm|
00000d40  4d 62 45 49 70 63 39 50  4c 50 49 71 63 62 65 56  |MbEIpc9PLPIqcbeV|
00000d50  65 34 33 70 30 58 53 6c  34 44 74 2d 6a 59 48 7a  |e43p0XSl4Dt-jYHz|
00000d60  2d 62 4b 74 54 53 59 4e  65 39 50 44 70 32 7a 38  |-bKtTSYNe9PDp2z8|
00000d70  33 4b 71 34 71 72 6b 7a  71 4c 62 44 68 77 72 39  |3Kq4qrkzqLbDhwr9|
00000d80  66 7a 58 49 62 43 5f 66  69 70 4d 4d 65 49 64 31  |fzXIbC_fipMMeId1|
00000d90  4b 6a 51 70 46 38 33 4a  4e 70 6b 58 48 6a 70 2d  |KjQpF83JNpkXHjp-|
00000da0  33 63 6c 42 68 70 65 56  5a 55 51 6d 50 74 52 42  |3clBhpeVZUQmPtRB|
00000db0  34 46 69 72 57 64 6f 35  4d 6e 36 6f 4c 30 51 67  |4FirWdo5Mn6oL0Qg|
00000dc0  71 6a 62 67 50 75 33 51  68 79 69 53 35 70 44 6c  |qjbgPu3QhyiS5pDl|
00000dd0  6b 6a 71 30 72 53 79 64  45 79 59 54 70 51 4d 51  |kjq0rSydEyYTpQMQ|
00000de0  70 5a 35 51 50 79 4a 4c  42 79 30 4c 2d 58 36 5f  |pZ5QPyJLBy0L-X6_|
00000df0  77 69 71 74 75 30 6d 70  52 44 51 73 6d 2d 62 76  |wiqtu0mpRDQsm-bv|
00000e00  61 6f 6f 57 65 35 53 63  45 6c 7a 61 2d 73 6b 4c  |aooWe5ScElza-skL|
00000e10  6e 64 4d 47 33 6d 33 50  70 58 30 67 44 7a 4b 7a  |ndMG3m3PpX0gDzKz|
00000e20  73 70 76 45 2d 4c 38 31  47 68 75 65 62 54 53 36  |spvE-L81GhuebTS6|
00000e30  33 7a 41 71 65 78 61 52  62 45 6a 39 6d 53 77 43  |3zAqexaRbEj9mSwC|
00000e40  57 38 4b 33 4e 63 65 72  52 58 56 31 45 77 4e 5a  |W8K3NcerRXV1EwNZ|
00000e50  6e 45 49 4b 65 5f 54 4c  74 53 2d 30 7a 31 65 39  |nEIKe_TLtS-0z1e9|
00000e60  7a 6c 33 4e 73 53 33 67  6b 72 2d 30 63 4b 46 2d  |zl3NsS3gkr-0cKF-|
00000e70  65 65 52 76 57 31 76 6f  64 49 59 49 4f 56 4a 59  |eeRvW1vodIYIOVJY|
00000e80  6b 35 61 58 58 66 76 6d  53 56 4b 58 72 33 71 68  |k5aXXfvmSVKXr3qh|
00000e90  41 7a 41 7a 46 49 50 7a  39 6c 39 71 7a 76 4d 55  |AzAzFIPz9l9qzvMU|
00000ea0  31 63 62 53 66 48 43 72  78 33 43 67 7a 4d 63 4d  |1cbSfHCrx3CgzMcM|
00000eb0  75 77 6b 79 4d 70 48 43  39 4b 55 71 5f 48 57 57  |uwkyMpHC9KUq_HWW|
00000ec0  68 5f 7a 61 41 72 35 6d  62 57 65 49 45 52 72 73  |h_zaAr5mbWeIERrs|
00000ed0  42 6d 65 52 36 43 76 4d  30 4d 4d 6e 48 76 77 79  |BmeR6CvM0MMnHvwy|
00000ee0  75 6a 66 42 4b 52 4b 72  76 58 45 62 55 55 6e 56  |ujfBKRKrvXEbUUnV|
00000ef0  51 6e 57 6d 5a 75 75 65  45 67 37 49 4e 4f 36 36  |QnWmZuueEg7INO66|
00000f00  52 78 36 7a 54 38 57 72  39 72 4c 44 70 71 32 63  |Rx6zT8Wr9rLDpq2c|
00000f10  45 73 4e 7a 7a 33 4a 70  64 63 6b 56 5a 72 39 5f  |EsNzz3JpdckVZr9_|
00000f20  78 39 64 46 4e 43 77 36  45 70 5a 78 41 4b 62 50  |x9dFNCw6EpZxAKbP|
00000f30  51 64 5f 74 35 71 6f 35  66 41 53 34 4f 67 46 4c  |Qd_t5qo5fAS4OgFL|
00000f40  47 61 66 77 78 70 38 78  65 64 73 2d 58 57 2e     |Gafwxp8xeds-XW.|
```

同内容的独立文本见 [round2_input.hexdump.txt](../artifacts/emu_out/sig_layer2/round2_input.hexdump.txt)。

### 先前一轮 SHA-256 的用途

同一个 ctx/out 栈地址被复用，两轮不是两条互相独立的“摘要生产路径”。

第一轮 init 在 10857，update 在 11037，`X2=0`；body 长度也由 JNI `GetArrayLength` 行 10120 确认为 0。final 入口行 11240，返回调用方行 24610，产出标准空消息摘要：

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

随后 bytesToHex 转成 64 字节小写 ASCII，作为第二轮消息偏移 1977–2040 的输入。旧 ctx 快照中的 `e41e4649b934ca49` 只是这类栈数据的残留，不能代替完整输入分析。

### SHA-256 实现与准确函数范围

| 角色 | 范围 | 长度 | 语义 |
|---|---|---:|---|
| init | `[0x5E5000, 0x5E5110)` | `0x110` | 清零累计字节数，写入标准 SHA-256 初始 state |
| update | `[0x5E5110, 0x5E5FEC)` | `0xEDC` | `update(ctx, data, size)`，累积消息并压缩完整块 |
| final | `[0x5E5FEC, 0x5E68FC)` | `0x910` | 加入标准 padding/bit length，输出 32 字节大端 state |
| transform | `[0x5E68FC, 0x5E8E88)` | `0x258C` | SHA-256 64 字节块压缩 |

第二轮 SHA 调用段位于业务函数内部 `0x29F3E8–0x29F544`：BL init=`0x29F3EC`，九次 BL update 如表，BL final=`0x29F540`，final 返回后下一条指令=`0x29F544`。这一段是调用编排，不是新函数。

运行顺序：init 入口行 **10846113** → 九次 update → final 入口行 **11638532** → 返回调用方 **11651902**。final 的 ctx/out 参数分别为 `0x797c84d960` / `0x797c84d940`。原始消息是上表字节拼接；**ctx 的长度、state、部分 block 属于计算状态，不是原始输入**。

### 原始输出与独立对拍

final 在行 11651599–11651888 写出完整 32 字节，返回前内存为：

```text
c6 82 5d c0 5c 65 6e 36 77 b6 38 5f b8 0c b2 2d
b2 8b db ed cd 82 ff e6 6e 1f e4 b0 33 48 e2 30
```

即：

```text
SHA256(导出的 3919 字节完整消息)
= c6825dc05c656e3677b6385fb80cb22db28bdbedcd82ffe66e1fe4b03348e230
```

[32 字节原始输出](../artifacts/emu_out/sig_layer2/round2_sha256.bin)与 Python `hashlib.sha256` 完全一致，全部 32 字节对拍通过。它不是 HMAC，也不是只输出后 16 字节。识别依据同时包括标准 init 常量、update 消息边界、final 输出和独立库结果。

最小复算：

```python
from pathlib import Path
import hashlib

root = Path("artifacts/emu_out/sig_layer2")
message = (root / "round2_input.bin").read_bytes()
expected = (root / "round2_sha256.bin").read_bytes()
assert len(message) == 3919
assert hashlib.sha256(message).digest() == expected
print(expected.hex())
```

## 函数边界修正：业务函数、SHA 函数与后处理

`sub_29B2FC` 是 native 业务函数，边界 **`[0x29B2FC, 0x2A3E6C)`，大小 `0x8B70`**。它内部有 OLLVM 间接跳转和指令替换，但不是字节码解释器。也不能因为索引没有正确识别 call，便断言它只是被 IDA 错吞并的一条无函数尾跳链。

此边界有三组独立证据：

- `.eh_frame` FDE 与 IDA 函数范围一致，见 `tiny_repair.json` 中对应项。
- trace 行 **10596** 的调用指令在 `0x191EF0`，下一条实际执行为行 **10597** 的 `0x29B2FC`；入口保存 FP/LR 和 callee-saved 寄存器，`0x29B318` 分配 `0x970` 字节局部帧，`0x29B31C` 设置 X19=SP。
- trace 行 **11661766** 执行 `0x29FB68 RET`，之前恢复寄存器和 SP，LR=`base+0x191EF4`，回到对应调用点之后。函数其他块可位于这个 RET 后，不能用首个 RET 地址截断静态范围。

误判根源是 **QBDI 文本的 BL 数值是相对当前 PC 的位移**，之前当作绝对目标，再按索引的错误目标推断“没有 call”和“存在 wrapper/thunk”。直接按实际执行验证：

| BL 所在 PC | trace 文本操作数 | PC + 位移 = 真目标 |
|---|---|---|
| `0x191EF0` | `0x10940C` | `0x29B2FC`，业务函数 |
| `0x2A2DC4` | `0x343228` | `0x5E5FEC`，第一轮 final |
| `0x29F40C` | `0x345D04` | `0x5E5110`，第二轮 update |
| `0x29F540` | `0x346AAC` | `0x5E5FEC`，第二轮 final |

因此 `0x343228/0x346AAC` 在这些 trace 行不是“两个 thunk 的地址”；`0x29F544` 是 final 返回点和后处理开始点，不是业务函数入口。旧“spill 槽位是输入”“0x29B2FC 是 WASM 解释器”“范围并非函数”等互相矛盾的表述已替换为以上结论。

## SHA-256 之后的前 16 字节算法

### 算法结论与输入边界

这段 native 后处理可以等价写成：**将原始摘要第 0 字节最高位置 1，再对前 16 字节做固定的 GF(2⁸) 矩阵变换，原样拼回后 16 字节。** 系数矩阵及完整实现见下文。GF 乘法的模多项式为 `x⁸+x⁴+x³+x+1`，即 `0x11B`，按字节约简时使用 `0x1B`。

设 `d` 是 SHA-256 的 32 字节原始输出，`s` 是单独拷贝的前 16 字节：

```text
s[0] = d[0] | 0x80
s[j] = d[j]                              (j = 1..15)
y[i] = XOR(j = 0..15, gf_mul(M[i][j], s[j]))   (i = 0..15)
y[i] = d[i]                              (i = 16..31)
x-mini-sig = lowercase_hex(y)
```

矩阵中的加法是 XOR，乘法是 GF(2⁸) 乘法，不能替换成整数乘加再 `% 256`。计算时保留 `s` 不变；这是把 native 中间变量和分散写回全部展开后的等价矩阵，不能一边计算一边覆盖 `s`。

此阶段没有额外密钥、S-box、AES 轮密钥或网络字段输入。不能仅因出现 `0x1B` 就命名为 AES 加密或标准 AES MixColumns。这里的实际效果是固定的有限域混合，且第 0 字节的原始最高位不再影响输出。

### 从指令到等价公式

后处理的执行入口是 `0x29F544`，最后一次摘要写入是 `0x29EFE0`，随后 `0x29EFFC` 调用 bytesToHex。它是 `[0x29B2FC,0x2A3E6C)` 内分散的基本块，不是一个地址连续的新函数，不能把上述入口与最后写入地址当成静态函数起止区间。本次入口至最后写入共执行 **5,525 条指令**。

`0x29F550` 从摘要指针读取 `d[0]`，随后关键指令为：

```asm
0x29F54C  MOV   W10, #0x1B
0x29F550  LDRB  W8, [X8]          ; d[0]
0x29F558  LSL   W8, W8, #1
0x29F568  SXTB  W11, W8
0x29F56C  EOR   W12, W8, W10      ; 第一次无条件 XOR 0x1B
0x29F570  CMP   W11, #0
...
0x29F6AC  LSL   W9, W12, #1
0x29F6B0  EOR   W11, W9, W10
0x29F6B8  CSEL  W8, W9, W11, GE
```

第一步在低 8 位上等价于 `xtime(d[0] | 0x80)`，因为 `xtime(x)=((x<<1) XOR (0x1B if x&0x80 else 0)) & 0xFF`。这里是第一步**无条件**异或，不能擅自改成对原始 `d[0]` 的普通条件 xtime；后续的 `SXTB/CMP/CSEL` 则依据被移位前字节的 bit7 选择约简，`STRB/LDRB` 体现字节截断。对高位为 0 的输入，这个差别会改变全部后处理结果。

其余数据运算由这些重复倍乘和 XOR 组合构成；穿插的地址加减与 `BR` 负责混淆控制流。恢复时从原始 ELF 的这段机器码执行 `F(0)` 和单位输入扰动，得到下面的等价系数；它们不是声称在 ELF 中找到了一张字面矩阵表。全部单比特检查发现：若不处理第 0 字节 bit7，普通 GF 仿射模型恰在这一位不一致；引入 `s[0] |= 0x80` 后得到统一公式。原生执行允许条件选择走其他路径，没有固定重放原样本的分支结果。

### 完整系数矩阵

每行对应一个输出字节 `y[i]`，每列对应一个输入字节 `s[j]`，均从 0 起计数；所有系数为十六进制。

```text
d3 aa 71 b0 6e 00 00 00 c0 00 00 00 85 00 00 00
1d 27 be c4 27 17 00 00 a5 e4 00 00 f7 8b 00 00
80 54 86 80 56 c2 d4 dd 0a d8 10 00 f2 2c 88 00
bc b2 2c dd f4 20 30 76 77 3a 93 0a a4 6c 89 e9
3e 5a ba e3 7d 4e e4 8b d0 5f 00 00 07 40 00 00
b3 b7 3b 20 6a 26 e5 2a a4 58 00 00 9e 68 00 00
02 64 ad 4c a0 5e 08 c7 ad 66 44 00 ff ac d2 00
bb 35 27 21 20 b2 3b 0f 66 1a a7 15 b0 47 34 42
36 83 e9 b5 ca 29 54 19 9f 36 3a 88 74 df 65 00
40 a2 49 f4 ad c3 5e a9 1f 18 6b d2 e6 42 5d 00
31 37 05 0f be 47 71 70 ab d6 d3 b9 c7 b2 fe 00
20 16 aa bf c7 65 a9 77 e8 af 16 5c a7 e8 23 17
27 66 95 75 3e ff 22 06 fc 9f 0f a3 7e 38 05 8e
ee 2b 96 59 25 95 29 d7 79 c5 a0 46 d9 35 42 f8
c4 c2 5b c1 e9 f7 11 51 fc 13 9e 5a 52 bc f1 34
c8 0b 4b b6 c9 81 54 11 6e 0a 5a 37 91 d1 72 57
```

例如本次第 0 字节的计算，`d[0]=C6` 的最高位已经为 1：

```text
y[0] = D3·C6 XOR AA·82 XOR 71·5D XOR B0·C0
       XOR 6E·5C XOR C0·77 XOR 85·B8
     = 02 XOR 09 XOR 05 XOR 10 XOR 9A XOR 57 XOR EB
     = 38
```

`·` 表示上述 GF 乘法。其余列系数为 0，不贡献到 `y[0]`。整个前缀由 `c6825dc05c656e3677b6385fb80cb22d` 转为 `38b9db7ad349350047f935eeb8e24624`；后缀仍为 `b28bdbedcd82ffe66e1fe4b03348e230`。

### 可直接运行的实现

完整代码位于 [algorithm/xmini/sig.py](../algorithm/xmini/sig.py)，包含上表 `MATRIX` 常量。下面函数直接使用该矩阵；仅依赖 Python 标准库 `hashlib`，没有调用原生库或查表返回本次签名。

```python
def gf_mul(a: int, b: int) -> int:
    """Multiply bytes modulo x^8+x^4+x^3+x+1 (0x11B)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return result


def postprocess_digest(digest: bytes) -> bytes:
    """Transform the first 16 bytes; retain the last 16 bytes exactly."""
    if len(digest) != 32:
        raise ValueError("SHA-256 digest must contain exactly 32 bytes")
    source = bytearray(digest[:16])
    source[0] |= 0x80
    result = bytearray()
    for row in MATRIX:
        value = 0
        for coefficient, byte in zip(row, source):
            value ^= gf_mul(coefficient, byte)
        result.append(value)
    return bytes(result) + digest[16:]


def signature_message(method: bytes, path: bytes, raw_query: bytes,
                      body: bytes, x_mini_mua: bytes) -> bytes:
    """Construct the observed message, without normalization or trailing LF."""
    body_hex = hashlib.sha256(body).hexdigest().encode("ascii")
    return b"\n".join((method, path, raw_query, body_hex, x_mini_mua))


def x_mini_sig(method: bytes, path: bytes, raw_query: bytes,
               body: bytes, x_mini_mua: bytes) -> str:
    message = signature_message(method, path, raw_query, body, x_mini_mua)
    return postprocess_digest(hashlib.sha256(message).digest()).hex()

```

项目根目录调用示例（参数均为 `bytes`）：

```python
from algorithm.xmini.sig import x_mini_sig

sig = x_mini_sig(
    method=b"GET",
    path=b"/api/sns/v6/homefeed",
    raw_query=raw_query_bytes,
    body=b"",
    x_mini_mua=mua_bytes,
)
```

返回 64 字符的小写十六进制签名；不自动编码字符串、排序 query 或补换行。该模块可单独复制使用，无项目运行时依赖。

第 0 字节最高位置 1 发生在 SHA-256 **输出副本**上，不修改哈希输入，也不修改 SHA-256 算法。`x_mini_sig()` 接收完整 x-mini-mua 字节；它不负责生成 x-mini-mua，query 的编码和参数顺序也由调用方原样提供。

### 逐字节证据与验证

| 输出索引 | 原始 SHA 字节 | 后处理字节 | 最后写入 PC | trace 行号 |
|---:|---|---|---|---:|
| 0 | `c6` | `38` | `0x29fe80` | 11652951 |
| 1 | `82` | `b9` | `0x29ee90` | 11653804 |
| 2 | `5d` | `db` | `0x29b5a4` | 11655355 |
| 3 | `c0` | `7a` | `0x29df00` | 11656548 |
| 4 | `5c` | `d3` | `0x2a2f78` | 11654662 |
| 5 | `65` | `49` | `0x29c83c` | 11654792 |
| 6 | `6e` | `35` | `0x29b5ec` | 11655373 |
| 7 | `36` | `00` | `0x29c6cc` | 11656591 |
| 8 | `77` | `47` | `0x29bf3c` | 11655852 |
| 9 | `b6` | `f9` | `0x2a35fc` | 11655904 |
| 10 | `38` | `35` | `0x29da10` | 11655995 |
| 11 | `5f` | `ee` | `0x29ebec` | 11656661 |
| 12 | `b8` | `b8` | `0x29e8e0` | 11657218 |
| 13 | `0c` | `e2` | `0x29bef4` | 11657297 |
| 14 | `b2` | `46` | `0x2a1ae8` | 11657349 |
| 15 | `2d` | `24` | `0x29efe0` | 11657426 |

验证脚本为 [analyze_sig_postprocess.py](../artifacts/scripts/analyze_sig_postprocess.py)，结果保存在 [postprocess_analysis.json](../artifacts/emu_out/sig_layer2/postprocess_analysis.json)。它加载未修改的原始 ELF，在 Unicorn ARM64 中从 `0x29F544` 执行至最后一次摘要写回；从 trace 恢复必要的栈指针和分派表数据，然后替换摘要输入。摘要之外的初始数据为地址/分派状态，没有另行填入与某个摘要匹配的中间计算结果。

已通过：

- 原样本的输出和 **5,525 条实际执行 PC 序列**均与 trace 一致。
- 128 个单比特输入，与等价实现逐字节相同。
- 前 16 字节逐个遍历 `0..255`，其余字节为 0，共 4,096 组，与原生实现一致。
- 256 组固定种子的随机 32 字节输入，以及原样本、全 0、全 FF、递增字节，共 260 组混合/边界输入一致；每组也验证后 16 字节保持不变。
- 原样本及混合用例检查每个数据读取，确认来自初始化数据或该次运行已写出的数据，排除依赖上一轮仿真残留内存。
- 将原样本首字节 `C6` 改为 `46`，原生输出不变，验证 bit7 被忽略这一性质。
- 从九个输入分段重新拼接 3,919 字节，标准 SHA-256 → 上述后处理 → 小写 hex，得到 JNI 实际请求头：

```text
38b9db7ad349350047f935eeb8e24624b28bdbedcd82ffe66e1fe4b03348e230
```

复现命令（项目 `.venv` 中已有 Unicorn 和 pyelftools）：

```sh
.venv/bin/python artifacts/scripts/analyze_sig_postprocess.py
```

验证覆盖此构建的后处理机器码和捕获的调用环境，不是对其他版本/命令分支的保证，也不是形式化等价证明。至此，本次消息输入、SHA-256、前 16 字节后处理、最终 hex 输出均已串通；x-mini-mua 的上游生成算法仍是独立问题。

## 复现与证据边界

恢复脚本为 [recover_sig_sha256.py](../artifacts/scripts/recover_sig_sha256.py)，用包含 duckdb 的 Python 运行。默认只读现有索引，不修改 trace DB、IDA 数据库或 ELF。

现有 importer 只派生 store 内存事件，没有派生 scalar load 读事件；因此 memory_read 在原始 query 缓冲上只有 31/1951 字节覆盖，不能补零后计算。本脚本从每次 update 实际执行的 load 指令、有效地址和寄存器结果重建输入，要求每段字节覆盖完整且重复观测无冲突。得到的 3,919 字节又通过 JNI 实参/最终 mua 对照以及 SHA-256 全摘要相等验证。

调用范围不依赖索引中误解相对 BL 操作数的 call/return 匹配；使用实际函数入口 PC、LR 指向的调用方继续地址和后继指令确定。上述限制同时解释了旧分析为什么会误判函数边界。

[恢复报告](../artifacts/emu_out/sig_layer2/sha256_recovery.json)保存两轮 init/update/final 的行号、分段地址/长度、覆盖数、SHA 输出、32 字节最后写入者和函数范围。完整输入与分段为本次真实样本，可复现本次哈希；拼接结构有调用段与逐字节证据支持，不声称已经覆盖所有命令和版本分支。

## MATRIX 固定性审计（2026-11-26 追加）

`algorithm/xmini/sig.py` 的 16×16 GF(2⁸) 矩阵是**编译进本构建机器码的常量**，不随请求/session/设备变化。证据四层：

1. **结构**：矩阵不是 ELF 数据表——trace 显示系数由 OLLVM 块内联的 xtime/EOR/CSEL 算术链 + `mov/movk` 立即数在执行中算出（docs §GF 矩阵推导）。同一 .so 重跑必然逐位相同。
2. **数据通路审计（本节新增，trace 行 11651902–11657600 全窗口）**：后处理 5,749 行内全部 305 个 `adrp` 逐一定性：
   - 121 个 → sub_29B2FC 自身代码页（+0x29B000–0x2A3000）：函数内字面池/块地址；
   - 181 个 → +0x85D000/+0x85E000：**OLLVM 间接跳转重定位指针表**。装载值 = 模块基址 0x79BAA02000 + (块偏移+混淆加数)，消费模式固定为 `ldr xN,[表] → mov/movk 算 32 位偏移 → add xN, 基, wM, sxtw → br xN`，br 目标与下一行 trace PC 逐一吻合（例：L11652184 装载 0x79BEA7E8D8 → L11652191 加偏移得 0x79BACA09F8 = 基址+0x29E9F8 → L11652194 `br x9` → L11652195 pc=0x29E9F8）。纯控制流，非数据；
   - 2 个 → +0x888000：bytesToHex（0x50C2E4）自己的 OLLVM 跳转表 + nibble 输出表（L11657578 `ldrb w1,[x8,x9] => 0x33`，'3' 即输出首字节 0x38 的高半 nibble）；
   - 1 个 → +0x8D1000：GOT 尾调 trampoline（`ldr x17,[got]; br x17`，L11657487–11657490）。
   **被算术消费的数据只有两类**：SHA digest buffer（0x797C84D940，本窗口内由 SHA final/矩阵变换写入）与 X19 帧内 spill 槽（本窗口内由同块算术写入）。无任何全局变量、session 状态、时间或设备指纹被读取——后处理是 digest 的纯函数。
3. **动态**：Unicorn 4,484 组输入（128 单比特 + 4096 穷举 + 260 随机）全部拟合到同一矩阵；若有输入依赖系数，单基线性拟合不可能全对。
4. **设计佐证**：服务器须以同一矩阵验签。

闭环旁证：bytesToHex 循环首字节 L11657574 `ldrb w24,[x19],#1 => 0x38`，最终 sig = `38b9db7a…e230`（L11665149 NewStringUTF），前缀吻合。

**边界**："固定"指本 libtiny 构建（9.54.0）。OLLVM 的 MBA 立即数与块布局每次编译随机化，app 版本更新后矩阵系数几乎必然不同，需按本文方法重新提取；方法本身可复用。单条 trace 不覆盖"存在其他代码分支走不同变换"的可能，但 sig 路径的 11 条 BL 编排固定、后处理仅此一块，Unicorn 已覆盖该块全输入空间。
