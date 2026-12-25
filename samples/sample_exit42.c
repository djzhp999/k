typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
void mainCRTStartup(void)
{
    ExitProcess(42u);
}
