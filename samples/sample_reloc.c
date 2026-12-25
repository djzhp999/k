typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__attribute__((noinline)) void f(void) { }
typedef void (*fnp)(void);
fnp g = f;
void mainCRTStartup(void) { ExitProcess(g == f ? 42u : 7u); }
