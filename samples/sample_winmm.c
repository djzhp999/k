typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__declspec(dllimport) DWORD __stdcall timeGetTime(void);
void mainCRTStartup(void)
{
    DWORD t = timeGetTime();
    ExitProcess(t > 0 ? 42u : 7u);
}
