# 商业加密壳 M0/M1 原型（x64 / x86）

本仓库是《商业加密壳开发文档 v1.1》的工程实现起点。当前完成 **M0** 以及 **M1b**：
Windows x64/x86 保护壳包含 PE 解析、`.shl` 壳区段、format 2 元数据校验链、AES-256-GCM 全量载荷加密与
LZSS 载荷压缩，以及 Stub 侧的原区段恢复、重定位、IAT 重建和依赖加载。M2a 进一步支持 exception 目录、
TLS 启动回调、证书表剥离和 LoadConfig 目标兼容。

M0 同时提供 **C++ Builder 核心 + Win32 原生 GUI**（`dist/shellpack-gui.exe`）与 C++ CLI（`dist/shellpack.exe`），
目标机器不需要 Python；Python Builder 仍保留用于对照测试与元数据验证。

- 设计文档：[商业加密壳开发文档-v1.1.md](商业加密壳开发文档-v1.1.md)
- v1.0 评审记录：[评审意见-v1.0.md](评审意见-v1.0.md)
- v1.0 原文：[商业加密壳开发文档-v1.0.md](商业加密壳开发文档-v1.0.md)

## 当前状态（M0/M1）

| 能力 | 状态 |
| :--- | :--- |
| PE32+ x64 / PE32 x86 解析、`.shl` 区段追加、入口改指 | ✅ |
| Stub 完全 PIC、无导入、无 CRT、固定 0x10000 字节映像 | ✅ |
| 元数据 format 2：固定头、TLV、对齐、重叠/越界检查 | ✅ |
| CRC（`SIGNATURE`/`RT_MAC` crc32=0 例外） | ✅ |
| `CONTENT_HASH`（SHA-256，跳过 `SIGNATURE`/`RT_MAC` 数据） | ✅ |
| `SIGNATURE`（Ed25519，域标签 `shell-metadata-v2`） | ✅ |
| `POLICY_BLOB`（Ed25519，域标签 `shell-policy-v1`） | ✅（最小 body，M3 填充策略内容） |
| `KDF_PARAMS`：RK 4 片 XOR、HKDF-SHA256 派生 `RIK` | ✅ |
| `RT_MAC`（HMAC-SHA256，跳过 `RT_MAC` 数据） | ✅ |
| `STUB_HASH`（SHA-256 覆盖 Stub 映像 0x10000 字节） | ✅ |
| OEP 直接 `jmp rel32`（Builder 回填；无需 IBT endbr） | ✅ |
| 载荷加密/压缩、IAT/重定位还原、依赖加载 | ✅ M1b（AES-256-GCM + LZSS） |
| 异常表、TLS 启动回调、证书剥离、Overlay 保留、LoadConfig 兼容、资源目录、S14 复验 | ✅ M2a |
| CFG 壳内 LoadConfig 副本 | ✅（x64/x86；真实 Windows 强制执行未在本环境验证） |
| 策略公钥轮换窗口 | ✅ M3a（当前/下一版策略公钥，窗口 2..4） |
| 策略 body / 基础反调试 / RiskVector 生成 | ✅ M3e（checks=PEB+NtGlobalFlag+NtQueryInformationProcess；response/privacy/whitelist；RVK HMAC 校验；severity 2/3 边界） |
| 受控失败 | ✅ M3a（NtTerminateProcess 退出码，无法解析时回退 ud2） |
| 延迟/Bound 导入、CLR | ⏳ M2b |
| 异常目录、TLS 回调、CFG/LoadConfig、资源/证书/Overlay | ⏳ M2 |
| 反调试、RiskVector、策略下限/公钥窗口、受控失败 | ⏳ M3 |
| VM Engine / Thunk / 异常透明函数 | ⏳ M4 |
| 授权、DLL reason 分发、CI L0–L4、SBOM/发布治理 | ⏳ M5 |
| **C++ M0 Builder 核心 / CLI** | ✅（与 Python Builder 输出互相验证） |
| **Win32 原生 GUI** | ✅（M0/M1a/M1b 三档；自动识别 x64/x86 输入；刷新版界面；本 headless 环境未做视觉验证） |
| **M1a：AES-256-GCM 加密 OEP 区段** | ✅（作为兼容/实验档保留；要求无重定位目录） |
| **M1b：全量载荷 + 压缩 + IAT/重定位/依赖还原** | ✅（AES-256-GCM + LZSS；原始区段清零；Stub 恢复区段、重定位、IAT；重定位已用强制换基址测试） |

**M0 的明文基线不是可发布保护**：`PAYLOAD.cipher_id=0` 仅用于打通“元数据—Stub—OEP”链路；
正式构建（M1 起）必须启用 AES-256-GCM 或 ChaCha20-Poly1305，且 `keys/` 中的开发密钥不得进入生产。

## 目录

```
builder/            Python Builder（参考实现/测试对照）
  pe.py             PE32+ 解析、增加 .shl 区段、入口改写
  metadata.py       元数据 format 2、签名、策略、RT_MAC、独立校验器
  packer.py         加壳 CLI（输出报告 JSON）
src/builder_cpp/    C++ Builder（GUI 实际使用的核心）
  packer.cpp        PE/元数据/签名/加密内核移植（与 Python 版行为一致）
  packer.h
  cli_main.cpp      C++ 命令行前端
  gui_main.cpp      Win32 原生 GUI
dist/               C++ 工具发布目录（shellpack.exe、shellpack-gui.exe、data/）
src/stub/           C + 汇编 Stub（freestanding）
  stub_entry.S      x64 纯 PIC 自举 + Builder 回填的 rel32 尾跳
  stub_entry_x86.S  x86 自举（Builder 重定位 + rel32 尾跳）
  stub.c            元数据校验主逻辑 + 载荷解密调度
  loader.c/.h       全量载荷恢复、重定位、IAT 重建
  peb_api.c/.h      PEB/Ldr 遍历、导出解析、LdrLoadDll、NtProtectVirtualMemory
  aes_gcm.c/.h      AES-256-GCM、AES-256-KW unwrap
  sha256.c/.h        SHA-256
  crypto.c/.h        CRC32 / HMAC-SHA256 / HKDF-SHA256 / CT compare
  stub_keys.h        gen_keys.py 生成（开发密钥，不入库）
vendor/tweetnacl.c  Ed25519 签名/验签（public domain）
vendor/aes.c        tiny-AES-c（public domain；C++ Builder 的 AES-256-KW）
samples/            极简退出码样本（exit42、winmm 依赖、带重定位样本）
tests/              M0 自动化测试（Python unittest + Wine）
tools/              密钥生成、Stub 构建、样本构建
build/              构建产物（忽略）
keys/               开发密钥（忽略；仅本地存在）
```

## 构建与运行

依赖：Python 3.12、`cryptography`、llvm-mingw（本地已放置）、Wine 9.0（用于端到端测试）。

```bash
# 1. 开发密钥（只做一次，生成到 keys/）
python3 tools/gen_keys.py

# 2. 构建 Stub 并提取 0x10000 字节 Stub 映像
python3 tools/build_stub.py

# 3. 构建极简 x64/x86 样本
python3 tools/build_sample.py

# 4. 加壳（默认 M0 明文；M1b 为全量加密）
python3 -m builder.packer \
  build/samples/sample_exit42.exe \
  build/packed/sample_exit42_packed.exe \
  --mode m1b \
  --report build/packed/sample_exit42_report.json

# 5. 构建 C++ CLI + Win32 原生 GUI（会先重建 Stub）
python3 tools/build_cpp.py
# 生成 dist/shellpack.exe、dist/shellpack-gui.exe、dist/data/

# 6. 运行（本机 Wine 9 路径）
WINE64=$HOME/.local/tools/wine9/wine-9.0-amd64/bin/wine64 \
  WINEARCH=win64 WINEPREFIX=$HOME/.wine9 WINEDEBUG=-all \
  "$WINE64" build/packed/sample_exit42_packed.exe
echo $?   # 期望 42（与未加壳样本一致）
```

Windows 上直接运行 **`dist\shellpack-gui.exe`**：输入/输出选择框 + “开始加壳”按钮。
`data\` 目录必须与 GUI 可执行文件同目录，里面是当前开发密钥、`stub_image.bin`、`stub_image_x86.bin` 与 `stub_x86_relocs.bin`（8 个必需文件）；发布包另外带 `policy_next_{priv,pub}.bin` 用于策略轮换测试/下一版策略签名（共 10 个文件）。也支持把这 10 个文件直接放在 exe 同目录；`build_cpp.py` 会同时给 `dist/` 和 `build/cpp/` 生成 `data/`。
命令行等价方式：

```bat
rem 默认 M0 明文（仅链路验证）
dist\shellpack.exe input.exe output.exe
rem M1a：仅加密 OEP 区段（要求无 base relocation）
dist\shellpack.exe input.exe output.exe --m1a
rem M1b：全量载荷加密 + IAT/重定位/依赖还原
dist\shellpack.exe input.exe output.exe --m1b
```

GUI 中的三档单选为 **M0 明文 / M1a 加密 OEP 段 / M1b 完整加密**（默认 M1b）。

工具链路径可用 `LLVM_MINGW_BIN` 覆盖；Wine 路径由测试从 `WINE64`/`WINE` 或默认位置查找。

## 自动化测试

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
# 若环境有 GNU make，也可用：make test
```

覆盖（当前共 60 项）：

- PE 结构：新增 `.shl`、入口、原数据目录保留、SizeOfImage/Headers；
- 元数据：TLV 集合、CRC 例外、content hash、签名、策略签名、RT_MAC、STUB_HASH；
- 负向：CRC/签名/RT_MAC/content hash/STUB_HASH/Stub 代码篡改均由 Stub 拒绝；
- 端到端：样本与加壳样本在 Wine 下均以退出码 42 结束；策略版本低于下限被拒；
- Builder 负向：非 PE、DLL 被拒绝（测试已覆盖）；TLS、证书表、Overlay、COFF 符号表由代码拒绝但尚未各有独立测试；
- C++ Builder：C++ CLI 在 Wine 下加壳并用 Python 独立校验元数据，再运行输出 EXE；AES-256-KW 与 Python `cryptography` 的结果逐字节一致；C++ 路径的头增长也已覆盖；
- 新增 M0 边界用例：Stub 保存全部入口 GPR、`metadata_size` 不得超出实际壳区段、策略签名/版本/min_stub 拒绝、TLV 重复/重叠/未知必需/保留位/encrypted/SIGNATURE crc 规则、Builder 拒绝 TLS/证书/Overlay/COFF；
- M1a：Python/C++ 加壳的 OEP 区段密文与明文不同、Wine 运行仍退出 42、密文篡改因 GCM tag 失败被拒；GCM/KW 自测与 Python 对照；
- M1b：原区段明文被清零、AES-GCM 全量载荷加解密、LZSS 压缩（`reserved=3`，样本载荷 4265→209 字节）、Stub 通过 `LdrLoadDll` 加载非默认 DLL（winmm）、IAT 重建；强制把加壳样本 `ImageBase` 改为 0x150000000 后由 Stub 应用原重定位仍退出 42；C++ CLI 用 `--m1b` 生成并运行通过；
- x86：PE32 解析、x86 Stub 自举（Builder 重定位 119 项）、M0/M1b 运行、winmm 非默认 DLL、LZSS 压缩、C++ CLI x86 加壳运行；x86 测试需要可用的 32 位 Wine，本机通过临时 32 位 glibc 前缀运行通过；
- M2a：x64 `.pdata` 恢复后经 `RtlAddFunctionTable` 注册；x64/x86 TLS 回调按元数据顺序执行（无 raw data）；签名证书表剥离后运行；非证书 Overlay 在壳区段后保留；x64/x86 CFG 目标使用壳内 LoadConfig 副本/Guard CF 表，Stub 保留 Loader 写入的 CFG 指针；x64/x86 resource 样本通过 FindResourceW 验证资源可访问；S14 运行期复验；
- M3a：策略版本 1 用当前策略公钥，版本 2/3 接受当前或下一版，版本 >=4 只接受下一版；策略窗口前后签名错误由 Builder/Stub 拒绝；篡改导致受控失败退出码非零，不再返回成功。
- M3b/M3d：策略 body 含 checks/response/privacy/whitelist TLV；Stub 在 RT_MAC 通过后检查 PEB `BeingDebugged`、`NtGlobalFlag`，并通过 `NtQueryInformationProcess` 查询 DebugPort/DebugObjectHandle/DebugFlags；检测到 severity 3 走受控失败，severity 2 默认继续执行（response bit0 可提升为失败）；白名单可屏蔽对应检查；RiskVector 使用 RVK HMAC 生成。RiskVector 的授权 API 消费尚未接入。
- M3e：`LOAD_CONFIG_META` 额外携带 LoadConfig 副本与 Guard CF Function Table 的 SHA-256；Stub 在恢复前校验，篡改副本/表将受控失败。

测试使用 Wine 9.0（`WINEDLLOVERRIDES=winedbg.exe=d` 便于快速失败）；如未安装 Wine，端到端用例会跳过。

## 关键实现说明（与 v1.1 文档对应）

- **format 2 的 `crc32` 例外**：`SIGNATURE`/`RT_MAC` 的 TLV 表项 `crc32=0`，Stub 不校验其数据 CRC；
  其表项仍进入 `CONTENT_HASH`/`RT_MAC`，因此不存在构建自引用（`builder/metadata.py` 与 `src/stub/stub.c` 一致）。
- **存储态镜像**：M0 没有可加密 TLV，但仍按 v1.1 的模型生成 `CONTENT_HASH`、`SIGNATURE`、`RT_MAC`；
  M1b 对压缩载荷使用 `VirtualAlloc` 临时解码视图，校验对象仍保持存储态元数据不变。
- **策略验签**：M0 在 S1 内完成；v1.1 允许 S1 或 S3。
- **OEP 跳转**：Builder 在 Stub 映像的 `stub_tail_jump` 处回填 `jmp rel32`，目标为原 OEP RVA；
  因为壳与载荷同一镜像，不依赖绝对地址或 IBT endbr；`STUB_HASH` 在回填之后计算。
- **入口寄存器**：`stub_entry` 在调用校验器前压栈保存 rax/rcx/rdx/r8..r11，校验完成后恢复再跳到 OEP；标准入口不依赖易失寄存器，但自定义入口可得到与 Loader 传入一致的状态。
- **元数据边界**：Stub 经 PEB 读取自身镜像基址与区段表，确认元数据（以及 Stub 映像）落在实际映射的 `.shl` 区段内后才解析 TLV，避免伪造 `metadata_size` 导致越界读。
- **Stub 布局**：Stub 映像 `0x10000` 字节（入口 RVA 0x1000，元数据偏移 0x10000，编译期 delta 0xF000）。
  这些常量集中在 `src/stub/stub_layout.h` 与 `builder/metadata.py`；改动时须同步。
- **栈探测**：Stub 的元数据校验帧约 0x4518 字节；构建时已链接 compiler-rt 的 `___chkstk_ms` 并移除
  `-mno-stack-arg-probe`，否则在真实 Windows 默认 4KB 栈提交下可能跨过 guard page。
- **失败行为**：M0 验证失败在 `fail_with()` 中执行 `ud2`（`rax` 为内部诊断码）；Windows/Wine 将其报告为
  illegal instruction。M3 将用 S1.5 解析到的 `NtTerminateProcess` 实现 §5.4 的受控失败退出码。
- **密钥**：M0 使用 `keys/` 下的开发私钥/公钥与 4 片 RK；`stub_keys.h` 由 `gen_keys.py` 生成并编入 Stub。
  `dist/data/` 里也包含这些**开发私钥**（C++ Builder 需要它们来签名元数据）。开发密钥与测试产物不得用于生产分发；
  正式发布前需要接入受保护的密钥管理/最小权限构建环境。

## 已知限制（M0/M1）

1. 支持 x64 PE32+ 与 x86 PE32 EXE；不支持 DLL、ARM64。x86 构建强制使用输入镜像的首选 ImageBase（清除 DYNAMIC_BASE、清空外层重定位目录），因此 x86 暂不支持 ASLR/换基址加载；x86 Stub 由 Builder 重定位，非 Loader 可重定位。
2. 拒绝 TLS 目录（包括无 raw data 的 TLS 回调；v1.1 的 EXE TLS 回调支持在 M2）。
3. 拒绝证书表、Overlay、COFF 符号表；不支持带这些项的目标（M1/M2 补齐）。
4. 当前支持三档：M0 明文；M1a 仅加密 OEP 区段（要求无重定位目录）；M1b 全量 AES-256-GCM + LZSS 压缩 + Stub 恢复区段/IAT/重定位/依赖。M1b 对非空 Exception、LoadConfig 可加壳；x64/x86 CFG 目标使用壳内 LoadConfig 副本（真实 Windows 的 CFG 强制执行无法在本环境验证）；CLR 仍拒绝。TLS 仅支持 EXE 进程启动回调列表且要求无 raw data/zero-fill；TLS raw data、DLL TLS、线程级回调由 Builder 拒绝。非证书 Overlay 会保留到壳区段之后；延迟/Bound 导入未做专门重建（Bound 的 IAT 会被普通解析覆盖），这些属于 M2b。x86 M1a 仍受“无重定位目录”限制；x86 M1b 可用。
5. 未实现反调试、策略内容、授权、VM、阶段标记；仅验证 `POLICY_BLOB` 的结构/版本/签名。
6. 未实现 `STAGE_MARKER` TLV；验证失败的诊断码通过 `ud2` 前的 `rax` 暴露（仅开发调试）。
7. 外层 PE 头（入口点、区段表、数据目录、DllCharacteristics）不在元数据签名/`STUB_HASH` 覆盖范围内。M1b 把载荷区段清零，直接跳到尾部 `jmp OEP` 不会得到可执行代码；但外层头仍无签名，`OUTER_HEADER_HASH`/Authenticode 策略属于后续工作（v1.1 附录 A 第 7 项）。签名目标会剥离证书表（输出不再带 Authenticode 签名）；非证书 Overlay 保留但位置会因头部增长/壳区段插入而变化。
8. GUI 在本 Linux 环境仅完成编译/链接验证；Wine 无 X display 时无法创建窗口（`nodrv_CreateWindow`），GUI 的加壳核心与 CLI 已通过 Wine 测试。真实 Windows 上仍需人工确认窗口/文件对话框交互。
8.1 GUI 使用 M0/M1a/M1b 三档单选，默认 M1b；带 Exception/LoadConfig/CLR 的输入在 M1b 下会明确报错，可切到 M1a/M0（均非完整保护）。
9. C++ Builder 与 Python Builder 均实现 M0/M1a/M1b 并保持测试一致；GUI 尚无反调试/VM/授权配置项。
10. **与 v1.1 S8 的当前偏差**：M1b 在 EXE 入口由 Stub 调用 `LdrLoadDll` 加载静态依赖，并直接用 PEB 导出表解析函数；尚未按 v1.1 构造外层明文导入目录/壳私有 IAT（`.shd`）。该做法在本机 Wine 的 EXE 样本上已通过（含 winmm 非默认 DLL），但不满足文档对 DLL loader-lock 的约束；支持 DLL 前必须改回外层导入目录方案或调整文档。
11. 延迟/Bound 导入重建、CLR、外层 PE 头签名、阶段标记、完整反调试/授权/VM 尚未实现；x86 无 ASLR（首选基址）支持；x64/x86 CFG 的最终强制行为仍需要在真实 Windows 上验证。M3e 实现 PEB/NtGlobalFlag 与 NtQueryInformationProcess 基础检查、RiskVector 生成与内部 HMAC 校验；授权 API 接入、硬件断点/时序类反调试与更多策略 body 字段仍待后续。

## 后续里程碑（按 v1.1 §9）

- **M1 剩余/后续**：延迟/Bound 导入完整还原、DLL loader-lock 路径、外层头完整性。
- **M2a 已完成**：异常表注册、TLS 启动回调、证书剥离、Overlay 保留、LoadConfig 兼容、x64/x86 CFG 壳内 LoadConfig 副本、S14 运行期复验；**M2b 尚未完成**：延迟/Bound、CLR 等。
- **M3a/M3d 已完成**：策略公钥轮换窗口、受控失败、策略 checks/response/privacy/whitelist body、PEB/NtGlobalFlag/NtQueryInformationProcess 基础反调试、RiskVector HMAC 生成与 severity 2/3 边界；**仍待**：RiskVector 授权 API 消费与完整反调试项。
- **M1 已完成**：AES-GCM 全量载荷、LZSS 压缩、PEB API 解析、依赖加载、原区段恢复、重定位、IAT 重建（当前依赖加载采用 `LdrLoadDll`，见已知限制 10）。
- **M2**：S10a/S9/S11/S12 与 S14；TLS EXE 回调、异常表、CFG/LoadConfig、资源/证书/内存头回写。
- **M3**：RiskVector、策略下限/公钥窗口、受控失败、反调试。
- **M4**：VM Engine、异常透明函数、Thunk、Native Escape。
- **M5**：授权、DLL reason、CI L0–L4、SBOM/发布治理、构建随机源。
