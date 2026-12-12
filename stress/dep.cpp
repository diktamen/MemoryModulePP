//
// A DLL for the payload to import: stresspayload_dep.dll, built from payload.cpp
// with STRESS_IMPORT_DEP, names stressdep.dll in its import table.
//
// Nothing else in the process loads it, so each memory load of that payload is
// a real load of this DLL and each unload a real unload, which is the case the
// ordinary payload (static CRT, kernel32 only) never reaches. See ImportTable.h
// in the library, and STILL-OPEN-ISSUES.md section 6a.
//
// The DllMain is there on purpose: a DLL with an entry point makes the loading
// thread take the loader lock to call it, after it has become load owner.
//
#include <Windows.h>

static volatile LONG g_attached = 0;

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
    UNREFERENCED_PARAMETER(module);
    UNREFERENCED_PARAMETER(reserved);
    if (reason == DLL_PROCESS_ATTACH) InterlockedIncrement(&g_attached);
    return TRUE;
}

extern "C" __declspec(dllexport) int StressDepAdd(int value) {
    return value + (g_attached > 0 ? 0 : 1);
}
