商业加密壳 M0–M3e 开发工具（Windows x64/x86）

1) shellpack-gui.exe : Win32 原生 GUI（自动识别 x64/x86 输入；M0/M1a/M1b 三档）
2) shellpack.exe     : CLI 等价工具（shellpack.exe input.exe output.exe [--m1b]）

重要：
- 必须保持 data/ 目录（8 个必需数据文件）与两个 exe 位于同一目录；发布包含额外 policy_next_priv.bin / policy_next_pub.bin（共 10 个文件），用于策略轮换测试和下一版策略签名。
- M0 是明文基线，仅供链路验证；请使用 M1b（--m1b）做正式功能验证。
- 目前仅支持 x64 PE32+ 与 x86 PE32 EXE；CLR/.NET EXE 已支持，但必须保留输出同名 `.config`；DLL、TLS raw data、COFF 符号表会被拒绝。
- M1b 支持 exception 目录、TLS 进程启动回调（无 raw data）、LoadConfig/CFG、资源目录、证书剥离与非证书 Overlay；延迟导入与 Bound Import 目录按 M1 规则清零/恢复，真实延迟导入样本通过。
- M3a+ 支持策略公钥轮换窗口、策略下限 2（拒绝 v1）、受控失败、策略 checks/response/privacy/whitelist body、PEB/NtGlobalFlag/NtQueryInformationProcess 基础反调试、RiskVector 生成，以及 CFG/LoadConfig 副本哈希校验。
- M3f 增加 OUTER_HEADER_HASH 外层头哈希校验；失败退出码低字节固定为 0xDE。
- M3g 增加 OVERLAY_META 与运行时 Overlay 文件哈希校验。
- 签名目标会剥离证书表，输出文件不再带 Authenticode 签名；非证书 Overlay 会保留在壳区段之后。
- x86 M1b 非 CFG 原生目标支持 ASLR/换基址加载；x86 CFG、CLR/.NET、M0/M1a 仍使用首选 ImageBase。
- data/ 内是开发私钥，仅供本地构建/测试；不要用于生产分发。
- 这是开发原型，不是可发布保护。
