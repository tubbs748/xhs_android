# register 载荷装配规格(自建匿名设备视角)

2026-11-27(2026-12-02 补 kk 证书链闭环,见 §3)。上承 [gid-register-input.md](gid-register-input.md)(样本解剖)与 [tiny-data-collection.md](tiny-data-collection.md)(采集面),本轮补齐:**e 块四个 Java 字段的生成器闭环、x86 复合摘要生产者、装配链路注解**。静态证据来自 live IDB + jadx(classes11/classes14 双视角,缺类已用 `jadx --single-class` 从 APK 补取)。

## 1. 装配管线(谁在什么时机做什么)

```text
任务链 0x2B7F88 → … → 0x2B80B4 → sub_2AF010(register worker,CFF,IDA 反编译在 0x2B0204 断)
  ├─ 0x2B0204: agg_basic  0x1CCCCC  ← 品牌/ABI/产品名 + statfs(/data,/sdcard)
  ├─ 0x2B0228: agg_ext    0x1CDADC  ← 其余采集(时间预算 1000ms;profile 是 2000)
  ├─ 0x2AFE84: serialize  sub_181A58 → 采集明文 JSON(样本 22 字段 1596B)
  ├─ 0x2AF7A0: packager   sub_1C03CC(明文, 1)
  │     d = Base64URL(PKCS7(AES-128-CBC(zlib(明文))))   [sub_1BFA48 四层]
  │     外层 a/c/g/k/p/s/u/v + e:
  │       0x1C6570: sub_31EED4(env, cls, mth, 0x9A6C3AE7, 0) → t.b → Java
  │       kud.j1.a() 返回 Map {sid, uid, device_id, rr}
  │       返回后 sub_5B3284 迭代读键,再补 cc/dd/kk/now/tt/vv(native,均=缓存读;生产者 sub_352F08,见 §3)
  ├─ 0x2AF248: 外层 serialize → 最终上传 JSON(样本 10 键 1834B)
  └─ 0x2AFA4C: sub_1CB670 → as_url_get(2) → sub_1CA834 → data.g → gid setter
```

## 2. d 明文 22 字段:生产者与自建要点

**已闭环(可直接复现)**:

| 字段 | 生产者 | 处理 | 自建要点 |
|---|---|---|---|
| x20/x21/x25 | sysprop 链 0x2E89E8/0x31BCE4 | 原样 | brand/abilist/name,设备档案一致即可 |
| x231/x232/x236/x237 | statfs 0x2E51CC(/data)、0x2E536C(/sdcard) | f_blocks·f_frsize、f_bavail·f_frsize | 模拟器常两组相同;真机 /data≠/sdcard 时不能写等值 |
| x47 | /proc/sys/kernel/random/boot_id(0x2E9354,缓存 0x8DB3E0) | **末位截断 bug**(erase 尾字符,35 字符) | 自建要复刻这个截断:36→35 |
| x110 | /proc/sys/kernel/random/uuid(0x2E9588,缓存 0x8DB408) | 同上截断 | 每次启动变化,不能写死 |
| x49 | 包信息 0x2E97A8(字符串对象 0x8DA4C0)=**t.h() cmd 0x50B439FD**(PackageInfo+GET_SIGNATURES/GET_SIGNING_CERTIFICATES,缓存;2026-12-02 selector 钉死) | 原样 | base.apk 安装路径,含随机化目录哈希;与签名材料(x86 源)同采集器 |
| x137 | 7 个运行时槽 0x8E2CB8..0x8E2CF0 各取 4B 拼接 28B → **MD5 大写 hex**(生成器 sub_50AE5C = 大写hex(MD5(concat(span{&槽,4}))),sub_5B31E8 建 vector,结果缓存 unk_8E2D08,once byte_8E2D00) | 已逐字节复算 + 生成器静态闭环(2026-12-02) | 槽值是运行时指针/时间类值;复刻时须取自同进程内存语义;同槽另有 8B×7=56B 变体(sub_50AE5C 第二调用点@0x26A804,缓存 unk_8E2D28/once byte_8E2D20,对应字段 xNN 未钉) |
| x145 | gid 缓存 map(包名→gid) | JSON 对象 | 首次注册为空或旧 gid |
| x86 | **复合摘要 sub_2E33A4**(本轮闭环来源序) | 12+ 路源依序喂 sub_513094,输出 40 位大写 hex(SHA-1 形) | 576B 上下文由 xmmword_111090/1106D0/110F00/110980/110580 + 24 个 imm64 初始化;源=3 段证书类字节串(0x2E2610/0x2E283C/0x2E32BC)、Java 串(0x5C7828/40)、0x2F22A4、once 缓存(0x2CDAC8/2EA108/2CD16C/2CD080/2CCF94)、JNI 字符串(0x5BBBC0) |

**锚点已定位、语义未完全闭环(自建时先按样本值构造,重点场景用 hook 替换)**:

| 字段 | 锚点 | 已知 |
|---|---|---|
| x46(16 hex) | "Java 回调路径" | 形态=Settings.Secure.ANDROID_ID 经典格式,但未证据闭环,不得指定 |
| x76(int, 样本 8) | sub_2EBB68 ← 缓存 sub_2EAB18 | 整数;疑似 CPU 核数,未闭环 |
| x77("flame") | 属性读取链 | 与 x25 同值但来源未合并 |
| x85(64 hex) | 异步缓存 0x8DB7E8(std::string 24B+ready@8DB800,锁 8DB750) | **已闭环(2026-12-02)= hex(AMediaDrm deviceUniqueId)**:pthread 异步预计算(工厂 sub_32737C→线程体 sub_3274D0→虚调用槽 3=sub_32728C:isCryptoSchemeSupported(ctx=qword_8D8FC8=16B DRM UUID,运行时指针)→createByUUID→getPropertyByteArray("deviceUniqueId")→sub_50C2E4 小写 hex 64 字符),泵 sub_327740(once 8DB728/8DB738/8DB7E0)等 cond 后发布;装配器 1CDADC@0x1D4234 读 |
| x128 | config:/abi: 两行 | Android 资源配置+ABI 描述,采集 API 未还原 |
| x165(9 条)/x189(=x165["4"]) | 连字符 5 段记录 | **已闭环(2026-12-02 T2 第三批)= 12 路径 lstat+statfs 文件系统指纹**:格式 `%ld%09ld-%lu-%lu-%s-%lu`(st_ctime+9 位 nsec、st_ino、st_dev、f_fsid `%08x%08x`、f_type);路径表 12 条全解(shell/GMS/webview/SELinux prop/fd0/fd1/sdcard…,详见 gid-register-input.md 第三批节);键号=join 循环计数 1..12,空记录跳过;x189=install_sessions 独立记录(缓存 8D8B28) |

**键名不是静态串**:xNN 键既不在蹦床解密目录也不在 .rodata,运行时计算('x'+数字)。所以不能用搜字符串的方式找装配点;按锚点函数定位。

**键号来源再证伪(T2 2026-12-02)**:全库无 `x%d`/`"xNN"` 串、无 u8/u16/u32 字段号表(相邻序列全空)、装配链 5 函数无字段号立即数(命中皆 CFF 加数假阳性)→**sub_1CDADC 只产有序 vector<string>**(join 块=151248 拷贝+push,无键),键由下游按位置配;键号=下游算术生成,静态不可读,须 hook 或全量符号求值。

**值银行采集器普查(T2 2026-12-02,详见 gid-register-input.md 同日节)**:原语 sub_512CC4=两端 trim 空白≤200、sub_512A7C=openat+read+close 整读;5 微型采集器(2F0A84/2F1320/2F17B4/2F2094/2F21A0)=producer 7C 壳→内层 CFF→trim;内层叶子=16CB20 fork 命令执行套件/2B85F0 ioctl/2C292C JSON 解析/32A078 strtol/16B78C vmp.m;2E97A8=t.h() 0x50B439FD 签名采集;5B4900=PackageManager(ActivityInfo/ResolveInfo,经 1BADE8=CallObjectMethodV);2E89E8=共享字节→串(×8);2AF010 尾部=ns→ms+µs 拆分(UMULL 0x10624DD3/LSR 38)。值银行 0x1CDB94 BLR=sub_2E247C(0x2831C5EC 是加数非 selector);0x1CDBCC=31EED4 cmd 0xDE84C8DA=rjc.f.a() Context。

**T2 第二批修正与静态上限(2026-12-02)**:①值银行内 31EED4 实际只有 **1 处**(0x1CDBCC);第二 BLR 块 0x1CDD90/0x1CDDC0 经 GOT 槽+加数 0x2831C5EC 解析=**sub_2BBB44/sub_181CE0**(同槽表族:[0x868E20]→2E247C、[0x868E28]→2E2610、[0x868E30]→184454、[0x868E38]→2CFE48、[0x868E40]→2BBB44、[0x868E48]→181CE0)。②x123 链 `sub_2E4174` = 2A72B8(10 个 once guard,内部调 t.h 0x50B439FD ×2)+2E495C(errno/文件操作形)+**sub_5BBBC0**(JNI 串包装:5AA004×3+CallObjectMethodV+5BB954/5BBD0C)——UA 侧 native 与 JNI 双路径。③静态字节全库无 `http.agent`/`Dalvik/`/`; U; Android `/`android_id`;fork 套件首段 0x16CB20–0x16D600 **零 .rodata 字符串引用**(仅异常文案)→命令/属性串运行时解密(init-array 解密层)。~~结论:x46/x77/x128/x165/x180/x189 的值级生成器静态已到收益递减点~~(**已被第三批部分推翻**:x165/x189 全闭环,见下)。

**T2 第三批:x165/x189 全闭环(2026-12-02)**——方法论:**"运行时解密"≠"静态不可读"**,配合 leaf_refs 闭式可离线恢复全部解密串。链:值银行 0x1D21F0 区三个独立 statfs 块(once→路径解密工厂→`statfs_record_builder`=sub_2EE0D8→缓存 8D8B00(shell)/8D8B28(**install_sessions=x189**)/8D8B50(webview));记录格式=**`%ld%09ld-%lu-%lu-%s-%lu`**(23B 模板运行时解密,leaf 1673C0):st_ctime+st_ctime_nsec 拼接、st_ino、st_dev、**f_fsid `%08x%08x`**(明文模板@0x10E971,全库唯一)、f_type;lstat(AT_SYMLINK_NOFOLLOW)+statfs 双 syscall,EINTR 重试。x165=`x165_path_vector_builder`(sub_2EE4B4):12 个 once 各解一条路径压 vector 0x8DB080,尾部 `x165_numbered_join_loop`(sub_324000)k=1..12 编号键插入 JSON(0x8DB070,sub_2B5AF0/181CE0),**空记录跳过=样本缺键 3/5/8**。12 路径全解:/data/system、/data/data、com.android.shell(反 root 面)、install_sessions、webview、GMS、radio/ffs/debuggerd_prop(SELinux 上下文)、/dev/fd/0、/dev/fd/1(stdin/stdout 重定向检测)、/sdcard。**键号=循环计数,此块静态可读**——"键号下游算术静态不可读"仅在装配链成立,不是普遍规律。x86(sub_2E33A4)的 12+ 路源含 3 条同型 statfs 记录(0x2E3D88/0x2E3E1C/0x2E3EB0→sub_513094)。自建值伪造时:x165 可按 12 路径离线重算(需要目标设备的真实 fs 元数据;纯形状伪造则保持 5 段格式+合理分量)。**仍开放:x46/x77/x128/x180**(+x76 数、x145 映射的底层采集、sub_2FFB48 三文件读、0x1D2904 块)。

## 3. e 块 10 键:Java 4 键闭环 + native 6 键

**Java 侧(kud.j1.a(),case 2,本轮闭环)**——config 装配在 kud.o1(`aVar2.f384015c = new j1(2)`):

| 键 | Java 来源 |
|---|---|
| sid | 游客态 `kcd.b.f280829a.d()`,否则 `uq.e0.f429674a.D().getSessionId()`(= 匿名用户会话) |
| uid | `kcd.b.f280829a.e()`(= userid hex) |
| device_id | `spc.r.e()`(app 侧 UUID) |
| rr | `String.valueOf(o1.f286982e)`(样本 "0") |

**native 补充(sub_1C03CC 内,本轮全部闭环)**——6 键全是**缓存读**,不是现场计算;契约槽(key 串在 off_869Bxx−0x0D333D94)与值源:

| 键 | 值源(.data) | 类型/语义 |
|---|---|---|
| now | qword_85F618 | flag-5 数值 = 绝对墙钟毫秒(sub_2E90FC: clock_gettime(REALTIME)→sec*1000+ns/1e6) |
| cc | qword_85F620 | flag-5 数值 = **耗时差 T2−T0**(tt/kk 获取开销,样本 52ms) |
| kk | qword_8D3DF8 | 字符串;packager 读其 SSO 头判**非空才继续**(hexrays 1139,惰性凭据门);值=Key Attestation 证书链处理串(见下) |
| tt | qword_8D3E10 | 字符串;样本 Base64 DER 形 |
| dd | qword_8D35A0 | 库加载时刻毫秒(sub_155284 静态初始化写入;样本 dd≈now−20s ✓) |
| vv | .rodata xmmword_110BB0 常量 | flag-5 常量 2 |

**唯一生产者 = sub_352F08**(CFF,0x212C;vtable 任务对象 0x8570E8 槽6,工厂 sub_35FDB8,包装链 sub_35FE40→35FE74→35FEAC):取 3 次 sub_2E90FC(T0/T1/T2),把 T1→85F618、T2−T0→85F620,再把两个栈字符串 sub_151C48 赋入 8D3E10(tt)/8D3DF8(kk),最后 sub_150E6C 加锁(sub_150D04+自旋)→ 写 → sub_150F64 解锁+**pthread_cond_broadcast**(锁对象 unk_8D3D68,136B,packager 是等待者)。

**tt = Java 回调返回串**:sub_5B1798(env, …) = NewObjectArray(2)(JNIEnv idx172)+SetObjectArrayElement×2(idx174)+sub_31EED4(CallStaticObjectMethodV,idx115,选择子 **0x6BC2503A**)+ExceptionCheck/Clear(idx228/17)+DeleteLocalRef(idx23),返回 jstring→std::string→8D3E10。回调方法(全库唯一缓存,~90 调用点):**com.xingin.tiny.internal.t.b(int, Object[])→Object**,jclass/jmethodID 缓存于 qword_8E2B10/8E2B18,由 sub_5AC21C 懒填充(类名 "com/xingin/tiny/internal/t" 由 tiny_dec_167ebc 解自 .rodata 0x1136E0;方法名 "b"=tiny_dec_16c080(byte 170);签名 "(I[Ljava/lang/Object;)Ljava/lang/Object;"=tiny_dec_1b8e74)。0x9A6C3AE7(4键)与 0x6BC2503A(tt)是同一方法的两个选择子。参数之一 = hex(byte_8D68F0)(32B **X25519 持久公钥**,keygen 写者 2026-12-02 静态闭环 = func 1D63D8:/dev/urandom 32B 私钥 × 基点 `09 00…00` → sub_5E8F84 核心,详见 x303-generator.md §6;hex 即 register body "k" 字段同值,签名返回串=e.tt=x303,全链见 [x303-generator.md](x303-generator.md))。

**kk(8D3DF8)=Key Attestation 证书链处理串(2026-12-02 全链闭环)**:packager 读的栈槽 X29-0x80 即全局结构 **S(unk_8E4AB0,0x60B,.bss 零初始化)**@+0x38(unk_8E4AE8)。sub_352F08 内 kk 由拼装循环逐段累加(sub_151718=append/sub_151ECC=`operator+(const char*, const string&)`,块 0x35430C/0x3543A4;段选择由 ctx+0x77 flag 决定 (ctx+0x80,len ctx+0x88) vs (ctx+0x98,byte ctx+0xA4),每轮结果重绑 ctx+0x80/0x88/0x90/0x77),累加到 0x354ED0 块时把 **(env, acc.data, acc.size)(SSO 感知)**传入 sub_5D0BE0——**即 attestation challenge = 此刻已拼的 kk 累加串**。链:

1. **sub_5D0BE0**(once-guard byte_8E4AA8)→ **sub_5D0A18**(env,ptr,len):NewStringUTF(qword_8D25E8=keystore alias **`sdswncxqwcbt2`**,13B,blob 0x1128BC/leaf 0x1673C0,单件 sub_167344 经 sub_153B3C once-guard 写入 8D25E8/8D2620)+ `new java.util.Date()`(构造器缓存对 8E46A0/8E46A8,T0=sub_2E90FC 计时)→ sub_5CEE30(env,ptr,len,&jdate,&jalias,0,&st2,&st1,sret=&chain)。
2. **sub_5CEE30** = Java t.b(**0xF9BA5BD7**) = **e4.c()**(KeyStore 懒初始化,f164983e≥3 重试上限;`sdswncxqwcbt2` 也在 Java 侧 e4 家族内使用);fast path=containsAlias+getCertificateChain(alias);慢路径 sub_5CF194 = KeyPairGenerator("EC") + KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN=4):setDigests("SHA-256") + setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")) + setCertificateNotBefore(now) + **setAttestationChallenge(byte[](acc))** + (StrongBox=false) + **setDevicePropertiesAttestationIncluded**(sub_5CDBF4,API 28+,38B,blob 0x11D28C/leaf 0x1853FC)+ setAttestKeyAlias + setCertificateSubject + build → generateKeyPair → chain(≤3 重试位)。
3. **sub_5CFF98**(env,ptr,len,&chain,&st1,&st2,&dur)结果**直接写进 S**(sret X8=&unk_8E4AB0@0x5d0b3c):chain[0]→Certificate.**getEncoded**(方法缓存 8E47F0;8E47E8=getPublicKey/8E47A8=verify,8E4798=PublicKey/8E4C18=Key/8E4C28=Key.getEncoded,类/方法名串全解)→GetArrayLength≠0→GetByteArrayElements→**sub_50AD3C=MD5(DER)→32 大写 hex**(摘要 16B→逐字节大写 hex;循环界 `CMP X22,#0xF`,nibble 内联算术 hi=`0x30|n`/`0x37+n`)→SetObjectArrayElement;再 i=len−1..0 逐证书 getEncoded→**sub_50E2DC=Base64**(0x50E508:reserve=UMULH(n+2,0xAAAAAAAAAAAAAAAB)<<1&~3=4·⌊(n+2)/3⌋,W2=0/W3=1 参数变体)→append→ReleaseByteArrayElements(mode 2=JNI_ABORT)。状态码族:+0x101 基线,0x3EB(1003)=getEncoded null/异常、0x3EC(1004)=len0、0x3ED(1005)=异常、0x3F3–0x3F6;S 布局:string a@+0x00、u16 状态@+0x18、vec<pair<string,string>>@+0x30(begin 8E4AD0/end 8E4AD8,stride 0x30)、**kk@+0x38**、dword 状态@+0x54、dur@+0x58(默认−1;sub_5D0BE0 内 T1−T0,注意与 e.cc=0x85F620(sub_352F08 自测 T2−T0)是两个不同测量)。
4. **预变换定案(2026-12-02)= stock MD5,kk 可离线逐字节重算**:kk = **大写 hex(MD5(chain[0] 的 DER 编码))**,RFC 1321 标准实现;样本 kk `9CF7B889208686F2F64F7A40DF81FB23` 与 DER 首字节 30 82 无关联(摘要输出),吻合。链条:sub_50AD3C 预填 24B 头 + 64B 块缓冲@+0x18 —— 头 = 计数 0(state[0]/state[4])+ IV A,B,C,D=67452301/EFCDAB89/98BADCFE/10325476(即 xmmword_1104E0=`00000000000000000123456789abcdef` + qword_111AB8=`fedcba9876543210`,各打包两个 LE u32)→ update **sub_50AFD0**(0x198;state[0/4]=字节计数:29 位低+进位高,无独立 bufcnt 字段——finalize 直接取计数&0x3F;攒满 64B 块即压缩)→ final **sub_50BC20**(0x1E0;0x80 填充+清零,bitlen≤55 时单块内补齐,>55 时先冲当前块再补一块;8B LE 比特长写在 buffer+0x38,bits_hi=bytes>>29 与标准一致)→ 摘要 = state[8/0xC/0x10/0x14] 四个 u32 LE 序列化 16B → 大写 hex。**压缩核心 = sub_50B168**(0xAB8):MD5 全部 64 个轮常量内联在指令里(45 个 MOVZ+MOVK 对 + 19 个 IDA 合并单 MOV 伪指令,逐一核对无一缺位),EXTR-lsb=32−r 覆盖全部 16 个轮转各出现 4 次(=64 轮),BIC×31=F 函数、ORN×16=G 函数、EOR×49=H/I。此前「全链无摘要器」作废:SHA-256 IV@0x110500 仍属独立子系统,但 kk 路径自带完整 MD5。全文搜 K 表扑空的原因 = 常量是指令内联立即数而非数据表(教训:扫常量必须扫 MOV/MOVK 立即数,不能只搜 .rodata 字节)。间接调用与分发 BR 全为「GOT 槽+加数去混淆」:off_888270+0x69CF4EDC(update 本地路径选择)、off_8882B8+0x45C66974=压缩、off_888230+0x4A0EABB8(final 本地路径选择)、0x888248+0x2E37BE04=压缩。姊妹函数 **sub_50AE5C 同族闭环(2026-12-02)**:入参 = vector<{ptr,len}> span,`LDP X1,X2,[X23],#0x10` 逐元素把**指向内容**喂同一个 MD5 状态(update 循环+末尾 finalize),输出 32 大写 hex——两个调用点:0x1D55B4(每槽 4B×7=28B,槽 0x8E2CB8..0x8E2CF0=**x137**,缓存 unk_8E2D08/once byte_8E2D00,与旧逐字节复算吻合)与 0x26A804(每槽 8B×7=56B,同组槽,缓存 unk_8E2D28/once byte_8E2D20,字段 xNN 未钉)。

结论:kk 由 AndroidKeyStore attestation 链派生,launch 级稳定、跨请求复用(非空即过门);**服务端不校验 e.kk/e.x302**(阴性对照 200,见 [x303-generator.md](x303-generator.md) §8)——自建按钉值伪造即可,无需重放 keystore 路径。hook 点更新:watchpoint base+0x8D3DF8/0x8D3E10 或直接 hook Java t.b() 返回值(选择子 0x6BC2503A)。85F618/85F620 无静态写者(全图扫描实证),写者即 sub_352F08。

**Play Integrity**:n5.a(str, mode)=完整性取证(mode 1=classic,2=standard,3=跨进程 v5 receiver;CloudProjectNumber 来自 config f384012y,包名黑名单时 1004049939761)。失败返回短占位串——**不会阻断请求**,自建可先用占位。

## 4. 自建设备的实操分层

1. **可直接离线复刻**:分层加密(zlib→PKCS7→AES→b64url,与 mua 共用 sub_1BFA48 链)、x137、x47/x110 截断、statfs、sysprop 串、外层信封结构。
2. **按样本值构造 + 需要时 hook**:x46/x76/x77/x85/x128/x180、x86(源序已知,合成源值可先抄真机);x165/x189 已可按 12 路径+格式串离线重算(2026-12-02 第三批)。
3. **必须运行时确认**:无(x85 已闭环=Widevine deviceUniqueId hex,§1 表;kk 链与 sub_50AE5C 均已闭环)。剩余=x85 的具体 UUID 变体(qword_8D8FC8 运行时指针,静态读不到字节;中文 Android 设备几乎必为 Widevine)与 8B×7 span 变体字段的 xNN 标签。Frida 门控点:sub_2E33A4 入口/出口、Java t.b() 返回值(0x9A6C3AE7/0x6BC2503A/0xF9BA5BD7 等选择子)、sub_1BFA48 三层;e.tt/e.kk 已闭环到 Java 返回串/keystore 链,只需 hook 确认内容来源。
4. **时序**:冷启动 JNI_OnLoad 返回 → cfg → sub_1CDADC(1000) → register → sub_1CDADC(2000) → profile → prb(GLM 时间线);register 预算 1000ms。
5. **恒定化已实现(2026-12-02)**:真机 register d 十项测量字段与信封 k/s 均为设备/launch 级恒定;d 结构**不含** x302/x185/x303(仅 96 字段 mua 遥测携带)。伪造端 `artifacts/harness/gid_register_flow.py --identity` 经 algorithm/identity.py 钉住这些生命周期,构造方案与实验设计见 [x303-generator.md](x303-generator.md) §8。

## 5. 证据边界

1. e 块 native 6 键(cc/dd/kk/now/tt/vv)与 Java 4 键的分界已实证(回调点 0x1C6570 + kud.j1 反编译);native 6 键的值源与唯一生产者 sub_352F08 已静态闭环,tt=Java t.b(0x6BC2503A) 返回串=SHA256withECDSA(Base64)(见 x303-generator.md);kk=attestation 证书链处理串,已闭环到「chain[0] getEncoded(DER)→**MD5**→32 大写 hex」(§3,标准 RFC1321 全常量实证)——自建 keystore 证书链时可离线逐字节重算 kk;但服务端不校验,kk/x302 均按钉值伪造即可。
2. x86 的源清单来自函数调用序,每源的原始输入未逐一还原;不要在未运行对拍前声称可离线复算 x86。
3. d 域 8 个开放字段的锚点函数来自既有文档,本轮未新增反编译;字段值随路径/缓存/预算变化,22 是样本数不是协议常数。
4. kud.j1 是 o1 的合成 lambda(case 编号 2= SupplementInfo;同类还有 case 0/3 等);jadx_out 缺 classes14 文件时用 `jadx --single-class` 补取(/tmp/n1out 已生成 n1/j1 两份,未入库)。
5. IDB 注解已写回(x86/0x1C6570/0x2AF010/0x1C03CC 四处)并 idb_save。
