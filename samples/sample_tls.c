typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__attribute__((used)) void __stdcall tls_cb(void *h, DWORD reason, void *r)
{
    (void)h; (void)r;
    if (reason == 1) ExitProcess(43);
}
void *volatile keep_tls = (void *)&tls_cb;
void mainCRTStartup(void) { ExitProcess(42); }
