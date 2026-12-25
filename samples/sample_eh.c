typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__attribute__((noinline)) void helper(int x) { if (x == 7) ExitProcess(7); }
void mainCRTStartup(void) { helper(1); ExitProcess(42); }
