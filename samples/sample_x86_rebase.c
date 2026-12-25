typedef unsigned int DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD);
#define PREFERRED_BASE 0x7FFE0000u
void mainCRTStartup(void)
{
    unsigned int peb = 0, base = 0;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    base = *(volatile unsigned int *)(peb + 8);
    ExitProcess(base != PREFERRED_BASE ? 42u : 7u);
}
