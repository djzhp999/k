#include <stdint.h>
typedef unsigned short wchar_t;
typedef unsigned int DWORD;
typedef void *HRSRC;
typedef void *HGLOBAL;
typedef void *HMODULE;
#define MAKEINTRESOURCEW(i) ((const wchar_t *)(uintptr_t)(i))
__declspec(dllimport) HRSRC __stdcall FindResourceW(HMODULE h, const wchar_t *name, const wchar_t *type);
__declspec(dllimport) HGLOBAL __stdcall LoadResource(HMODULE h, HRSRC r);
__declspec(dllimport) void * __stdcall LockResource(HGLOBAL h);
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
static const char expect[] = "HELLO-RESOURCE";
void mainCRTStartup(void)
{
    HRSRC r = FindResourceW((HMODULE)0, MAKEINTRESOURCEW(101), MAKEINTRESOURCEW(10));
    if (!r) ExitProcess(7);
    HGLOBAL h = LoadResource((HMODULE)0, r);
    if (!h) ExitProcess(8);
    const char *p = (const char *)LockResource(h);
    if (!p) ExitProcess(9);
    for (unsigned i = 0; i < sizeof(expect) - 1; i++)
        if (p[i] != expect[i]) ExitProcess(10);
    ExitProcess(42);
}
