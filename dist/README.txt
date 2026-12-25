商业加密壳 M0 开发工具（Win32 x64）

1) shellpack-gui.exe : Win32 原生 GUI（输入/输出选择 + 开始加壳）
2) shellpack.exe     : CLI 等价工具（shellpack.exe input.exe output.exe）

重要：
- 必须保持 data/ 目录与两个 exe 位于同一目录；data/ 包含当前开发密钥和 stub_image.bin。
- 当前是 M0 开发基线：载荷不加密、不压缩，仅用于验证“PE 加壳 - 元数据校验 - 跳转 OEP”链路，不是可发布保护。
- 仅支持 x64 PE32+ EXE；TLS、DLL、Overlay、证书表、COFF 符号表会被拒绝。
- data/ 内是开发私钥，仅供本地构建/测试；不要用于生产分发。
