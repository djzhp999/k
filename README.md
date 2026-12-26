# 商业加密壳 M0–M3g 原型（Windows x64 / x86）

本仓库是《商业加密壳开发文档 v1.1》的工程实现原型。当前已实现 **M0、M1a/M1b、M2a、M3a–M3g**：

- Windows x64/x86 PE 就地保护壳
- format 2 元数据校验链（CRC / CONTENT_HASH / Ed25519 / RT_MAC / STUB_HASH）
- M1b：AES-256-GCM 全量载荷 + LZSS 压缩 + 原区段/IAT/重定位/依赖恢复
- M2a：x64 异常表注册、TLS 启动回调、证书剥离、Overlay 保留、资源目录、CFG/LoadConfig 壳内副本、S14 复验
- M3：策略公钥轮换、策略 body、基础反调试、RiskVector、受控失败与 severity 2/3 边界
- C++ Builder 核心 + Win32 原生 GUI + C++ CLI；Python Builder 作为参考实现和独立校验器

M1b 对输入目标支持：Exception、LoadConfig（含 CFG）、资源、非证书 Overlay、证书表（剥离后运行）、
EXE 进程启动 TLS 回调（无 raw data/zero-fill）。CLR/.NET EXE 已支持，但需要同名 `.config`（Builder 会自动生成或复制）；DLL、TLS raw data、DLL TLS、线程级 TLS 仍被拒绝。

- 设计文档：[商业加密壳开发文档-v1.1.md](商业加密壳开发文档-v1.1.md)
- v1.0 评审记录：[评审意见-v1.0.md](评审意见-v1.0.md)
- v1.0 原文：[商业加密壳开发文档-v1.0.md](商业加密壳开发文档-v1.0.md)

## 当前能力

| 能力 | 状态 |
| :--- | :--- |
| PE32+ x64 / PE32 x86 解析、`.shl` 区段追加、入口改指 | ✅ |
| Stub 无导入、无 CRT；x64 纯 PIC；x86 Builder 重定位；M1b 非 CFG 支持 ASLR | ✅ |
| 元数据 format 2：固定头、TLV、对齐、重叠/越界/未知必需检查 | ✅ |
| CRC（`SIGNATURE`/`RT_MAC` 的 crc32=0 例外） | ✅ |
| `CONTENT_HASH`、`SIGNATURE`、`RT_MAC`、`STUB_HASH` | ✅ |
| `KDF_PARAMS`：RK 4 片 XOR + HKDF-SHA256 派生 RIK/KEK/RVK | ✅ |
| M0 明文基线、M1a OEP 段加密、M1b 全量加密 + 压缩 | ✅ |
| 载荷解密/解压、区段恢复、重定位、IAT/依赖加载 | ✅ M1b |
| x64 异常表注册、TLS 启动回调、证书剥离、Overlay 保留 | ✅ M2a |
| 资源目录、LoadConfig、x64/x86 CFG 壳内副本 | ✅ M2a（真实 Windows CFG 强制未在本环境验证） |
| `LOAD_CONFIG_META` 携带 LoadConfig 副本 / Guard CF 表的 SHA-256 | ✅ M3e |
| `OUTER_HEADER_HASH` 外层 PE 头哈希 | ✅ M3f（Stub 在 S1 校验；不能阻止加载器在 Stub 前处理 TLS/LoadConfig） |
| `OVERLAY_META` / 运行时 Overlay 文件哈希 | ✅ M3g（Stub 在依赖加载后读取自身文件校验；篡改即失败） |
| `POLICY_BLOB` 公钥轮换窗口（当前/下一版，窗口 2..4）；策略下限提升到 2 | ✅ M3a+（v1 已拒绝） |
| 策略 body：checks/response/privacy/whitelist | ✅ M3c |
| PEB `BeingDebugged`、`NtGlobalFlag`、`NtQueryInformationProcess` 检查 | ✅ M3d |
| RiskVector 生成、RVK HMAC、severity 2/3 边界 | ✅ M3e（授权 API 消费尚未接入） |
| 受控失败 `NtTerminateProcess` | ✅ M3a |
| 延迟导入（外层 dir 清零、Stub 还原后由目标延迟加载器解析） | ✅（x64/x86 真实 lld-link 样本） |
| x86 ASLR（M1b 非 CFG） | ✅（外层 reloc 表 + Stub 归约 hash；CFG x86 仍固定首选基址） |
| Bound Import 忽略 / 清零 | ✅（Stub 恢复后清除 DataDirectory[11]） |
| CLR/.NET EXE + `.config` | ✅ M1b（外层 CLR 目录清零，Stub 恢复后调用 mscoree `_CorExeMain`；Builder 生成/复制 `.config`） |
| DLL、完整反调试 | ⏳ 后续 |
| M4：VM Engine / Thunk / 异常透明函数 / Native Escape | ⏳ 未开始 |
| M5：授权、DLL reason、CI L0–L4、SBOM/发布治理 | ⏳ 未开始 |
| C++ Builder 核心 / CLI | ✅（与 Python Builder / 独立校验器对照） |
| Win32 原生 GUI | ✅ 三档模式、x64/x86、布局修复；本环境无 X，未做视觉截图 |
| Python Builder | ✅ 参考实现 + 测试校验 |

**M0 明文基线不是可发布保护**：`PAYLOAD.cipher_id=0` 仅用于链路验证；正式构建请使用 **M1b**。
`keys/` 与 `dist/data/` 中是**开发密钥**，不得用于生产分发。

## 目录

```
builder/            Python Builder（参考实现/测试对照）
  pe.py             PE32/PE32+ 解析、增加 .shl 区段、入口改写
  metadata.py       元数据 format 2、签名、策略、RT_MAC、独立校验器
  packer.py         加壳 CLI（输出报告 JSON）
src/builder_cpp/    C++ Builder（GUI 使用的核心）
  packer.cpp        PE/元数据/签名/加密/CFG/资源内核
  packer.h
  cli_main.cpp      C++ 命令行前端
  gui_main.cpp      Win32 原生 GUI
dist/               发布目录（shellpack.exe、shellpack-gui.exe、data/）
src/stub/           freestanding C/asm Stub
  stub_entry.S      x64 PIC 入口 + Builder 回填的 rel32 尾跳
  stub_entry_x86.S  x86 入口（Builder 重定位 + rel32 尾跳）
  stub.c            元数据/策略/反调试/载荷调度
  loader.c/.h       载荷恢复、重定位、IAT 重建
  peb_api.c/.h      PEB/Ldr/导出解析、LdrLoadDll、NtProtectVirtualMemory
  aes_gcm.c/.h      AES-256-GCM / AES-256-KW unwrap
  sha256.c/.h       SHA-256
  crypto.c/.h       CRC32 / HMAC-SHA256 / HKDF-SHA256 / CT compare
  stub_keys.h       gen_keys.py 生成（开发密钥，不入库）
vendor/             tweetnacl（Ed25519）、tiny-AES-c
samples/            极简退出码/异常/TLS/CFG/资源样本
tests/              unittest + Wine 端到端测试
tools/              密钥、Stub、样本、C++ GUI/CLI 构建脚本
build/              构建产物（忽略）
keys/               开发密钥（忽略，仅本地）
```

## 构建与运行

依赖：Python 3.12、`cryptography`、llvm-mingw、Wine 9.0（端到端测试使用）。

```bash
# 1. 开发密钥（首次）
python3 tools/gen_keys.py

# 2. 构建 Stub（x64/x86）
python3 tools/build_stub.py

# 3. 构建样本
python3 tools/build_sample.py

# 4. Python 加壳（默认 M0；正式测试用 M1b）
python3 -m builder.packer \
  build/samples/sample_exit42.exe \
  build/packed/sample_exit42_packed.exe \
  --mode m1b

# 5. 构建 C++ CLI + GUI（会重建 Stub）
python3 tools/build_cpp.py
# 产物：dist/shellpack.exe、dist/shellpack-gui.exe、dist/data/

# 6. Wine 运行
WINE64=$HOME/.local/tools/wine9/wine-9.0-amd64/bin/wine64 \
  WINEARCH=win64 WINEPREFIX=$HOME/.wine9 WINEDEBUG=-all \
  "$WINE64" build/packed/sample_exit42_packed.exe
echo $?   # 期望 42
```

Windows 上运行 **`dist\shellpack-gui.exe`**：选择输入/输出，模式选择 **M1b**，点击“开始加壳”。
`data\` 必须与 exe 同目录，包含 8 个必需文件，发布包另带 `policy_next_priv.bin` / `policy_next_pub.bin`（共 10 个）。
也支持把 10 个文件直接放在 exe 同目录。**`dist/data/` 含发布私钥，不要把整个 builder 包分发给客户。**

命令行等价方式：

```bat
rem 默认 M0 明文（仅链路验证）
dist\shellpack.exe input.exe output.exe
rem M1a：仅加密 OEP 区段（要求无 base relocation）
dist\shellpack.exe input.exe output.exe --m1a
rem M1b：全量载荷加密 + IAT/重定位/依赖还原
dist\shellpack.exe input.exe output.exe --m1b
```

C++ CLI 还支持 `--policy-version <n>`、`--policy-next`；Python CLI 支持 `--policy-version`、
`--policy-signer policy|policy_next`。

## 自动化测试

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

当前共 **72 项**，覆盖：

- PE 结构、元数据 TLV/CRC/content hash/签名/RT_MAC/STUB_HASH/策略窗口；
- 负向：CRC、签名、RT_MAC、content hash、Stub 代码、策略版本/窗口、CFG 副本、外层头、Overlay 篡改；
- M0/M1a/M1b 端到端（x64/x86）与 GCM/KW 自测；
- x86 Stub 重定位、非默认 DLL、LZSS 压缩、C++ CLI x86；
- 真实 lld-link 延迟导入样本（x64/x86）：外层 dir 清零、Stub 运行后由目标延迟加载器解析；
- x86 高基址（0x7FFE0000）强制换基址样本：外层 reloc 表、Stub hash 归约、Python/C++ 加壳运行退出 42；
- CLR/.NET 样本（x64/x86）：Builder 生成 `.config`，Stub 调用 `mscoree!_CorExeMain`，程序输出 hello 并退出 42；
- M2a：异常注册、TLS 回调、证书剥离、Overlay 保留、资源、CFG LoadConfig 副本、S14；
- M3a–M3e：策略公钥窗口、策略 body、受控失败、基础反调试、RiskVector、CFG/LoadConfig 哈希；
- C++ CLI 与 Python Builder 交叉验证。

端到端测试使用 Wine 9.0；`WINEDLLOVERRIDES=winedbg.exe=d` 便于快速失败。没有可用 Wine 时端到端用例会跳过。

## 关键实现说明

- **format 2**：`SIGNATURE`/`RT_MAC` 的 TLV 表项 crc32=0，但仍进入 `CONTENT_HASH`/`RT_MAC` 的表结构范围。
- **载荷完整性**：M1b 载荷 blob 由 AES-256-GCM 认证；元数据由发布签名与 RT_MAC 保护。
- **OEP 跳转**：Builder 在 Stub 尾跳处回填 `jmp rel32` 到原 OEP RVA；`STUB_HASH` 在回填后计算。
- **Stub 布局**：Stub 映像 0x10000 字节，入口 RVA 0x1000，元数据偏移 0x10000；常量见
  `src/stub/stub_layout.h` 与 `builder/metadata.py`。
- **CFG/LoadConfig**：壳内副本与 Guard CF 表位于 `.shl` 区段尾；`LOAD_CONFIG_META` 记录二者的 SHA-256，
  Stub 在恢复前校验。注意 Windows 可能已在 Stub 之前读取 LoadConfig，因此这不是“加载前防篡改”，
  外层头完整性仍需 Authenticode/`OUTER_HEADER_HASH`。
- **外层头完整性**：`OUTER_HEADER_HASH` 由 Builder 在最终头生成后计算，Stub 在 S1 按 `SizeOfHeaders` 校验；它不能阻止 Loader 在 Stub 前处理 TLS/LoadConfig。
- **受控失败**：失败通过 `NtTerminateProcess`，低字节固定为 `0xDE`，避免诊断码和正常退出码（如 42）混淆；无法解析 API 时回退 `ud2`。
- **反调试**：策略 `checks` 位控制 PEB、NtGlobalFlag、NtQueryInformationProcess；结果只形成 RiskVector，
  不参与载荷解密或任何密钥派生。RiskVector 目前仅在壳内用于检查点判定，尚未接入授权 API。
- **策略验签**：在 S1 验证；公钥由编译期窗口选择；策略 body 结构校验失败即受控失败。
- **依赖加载**：当前 EXE 路径在 Stub 内调用 `LdrLoadDll` 并解析导出；尚未按 v1.1 构造外层明文导入目录/壳私有 IAT。

## 已知限制与安全边界

1. 仅支持 x64 PE32+ 与 x86 PE32 EXE；不支持 DLL、ARM64。x86 M1b 非 CFG 原生目标支持 ASLR：Builder 在 Stub 尾部的空闲区生成外层重定位表，Stub 计算 hash 时按实际基址归约绝对项；真实高基址（0x7FFE0000 冲突）样本已验证。x86 CFG 目标、CLR/.NET 目标、M0/M1a 仍固定首选 ImageBase。
2. CLR/.NET EXE 支持：外层 CLR 目录清零，Stub 恢复区段/数据目录后调用 `mscoree!_CorExeMain`；**必须保留输出同名的 `exe.config`**，否则 CLR 无法选择运行时。Builder 若发现输入同名 `.config` 会复制，否则生成带 `supportedRuntime v4.0` 的配置；x64 Stub 还能在缺失 `.config` 时自动创建默认配置（x86 仍依赖 Builder 生成的文件）。若输入配置存在但缺少 `supportedRuntime`，当前仍会原样复制，CLR 可能失败。TLS 仅支持 EXE 进程启动回调列表且无 raw data/zero-fill；TLS raw data、DLL TLS、线程级 TLS 由 Builder 拒绝。
3. 延迟导入支持：外层 DataDirectory[13] 被清零，Stub 恢复原目录后由目标自带延迟加载器解析（真实 lld-link 样本通过）。Bound Import 目录在外层清零，Stub 恢复后也会把 DataDirectory[11] 清零，旧绑定地址不被使用；有绑定的目标仍按普通导入解析。
4. x86/x64 CFG 的真实 Windows 强制执行行为未在本环境验证；Wine 下样本通过。
5. 完整反调试未实现：硬件断点、时序类检查等仍缺；RiskVector 尚未接入授权 API，severity 2 的授权降级路径未实现。
6. 外层 PE 头已有 `OUTER_HEADER_HASH` 并在 S1 校验；但 Windows Loader 可能已在 Stub 之前处理 TLS/LoadConfig，且把入口改到 Stub 之外不会经过该校验。Authenticode 尚未实现；输出会剥离证书表。
6.1 `SHELL_MIN_POLICY_VERSION=2`，策略版本 1 的包会被 Builder/Stub 拒绝；后续提高策略版本时必须同步提高这个编译期下限。
6.2 CLR/.NET 输出需要同名 `.config`；如果只复制 exe、不复制 `.config`，CLR 无法选择运行时。Builder 会在输出旁生成或复制该文件。
7. Overlay 已有 `OVERLAY_META` 与运行时文件哈希校验；如果文件路径不可访问或无法读取，会按完整性失败处理。覆盖开始时 Stub 读取的是自身文件末尾的 Overlay。
8. `STUB_HASH`/`RT_MAC` 是 Stub 自校验；补丁版 Stub 可绕过。RK 分片嵌在 Stub 中，M4 VM/Anti-Dump 未实现。
9. 未实现 `STAGE_MARKER`、`AUTH_BLOB`、`VM_ENTRY_TABLE`、`LAYOUT_DESC`。
10. 发布包 `data/` 包含开发私钥（`release_priv.bin`、`policy_priv.bin`、`policy_next_priv.bin`、`rk.bin`）；
    只应在本地构建使用，不能分发给最终用户。
11. GUI 布局已修复（单选项宽度、底部两行说明、状态栏换行、窗口高度），但本 headless 环境无 X 显示，
    未做实际截图；Windows 高 DPI 缩放仍需人工确认。

## 后续里程碑（v1.1 §9）

- **M1 剩余**：DLL loader-lock 路径、Authenticode/GC 外层头策略。
- **M2a 已完成**；剩余：DLL 支持及相关加载/异常语义。
- **M3a–M3e 已完成**；剩余：授权 API 接入 RiskVector、完整反调试项、更多策略 body 字段。
- **M4**：VM Engine、异常透明函数、Thunk、Native Escape、静态异常表注册。
- **M5**：授权（离线/在线）、DLL reason 分发、CI L0–L4、SBOM/发布治理。

当前仍是**开发原型**，不应作为生产级保护发布。
