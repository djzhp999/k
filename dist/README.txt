商业加密壳 M0/M1b 开发工具（Windows x64/x86）

1) shellpack-gui.exe : Win32 原生 GUI（自动识别 x64/x86 输入；M0/M1a/M1b 三档）
2) shellpack.exe     : CLI 等价工具（shellpack.exe input.exe output.exe [--m1b]）

重要：
- 必须保持 data/ 目录（或 8 个数据文件）与两个 exe 位于同一目录；data/ 包含当前开发密钥、x64/x86 Stub 映像和 x86 Stub 重定位表。
- M0 是明文基线，仅供链路验证；请使用 M1b（--m1b）做正式功能验证。
- 目前仅支持 x64 PE32+ 与 x86 PE32 EXE；DLL、TLS、Overlay、证书表、COFF 符号表会被拒绝。
- M1b 会拒绝非空 Exception / LoadConfig / CLR 目录；延迟/Bound 导入未做专门重建。
- x86 构建强制使用输入镜像的首选 ImageBase，不支持 ASLR/换基址加载。
- data/ 内是开发私钥，仅供本地构建/测试；不要用于生产分发。
- 这是开发原型，不是可发布保护。
