// Two MemoryModulePP copies in one process.
//
// A host and its plugins can each bring their own copy of the library. Built
// with different MMPP_NAMESPACE values (see MemoryModule/MmpNamespace.h) the
// copies must not find each other's global data, and must not take each other's
// modules for their own, while both go on working against the one ntdll they
// share. This loads the TLS payload from both copies on eight threads at once,
// and checks that copy B refuses to free a module copy A mapped.
//
//   twocopy <dll-a> <dll-b> <payload> [shared]
//
// Pass "shared" when both DLLs were built with the SAME namespace: then they
// are expected to share, and B freeing A's module is expected to work.
//
#include <windows.h>
#include <stdio.h>
#include <vector>
#include <atomic>
typedef void* HMM;
struct Copy { HMODULE m; HMM (WINAPI *load)(PVOID); BOOL (WINAPI *unload)(HMM); };
static std::vector<char> g_img; static std::atomic<int> g_fail{0}, g_ok{0};
static Copy g_c[2]; static int g_iters = 300;
static DWORD WINAPI worker(LPVOID p) {
    Copy& c = g_c[(INT_PTR)p & 1];
    for (int i = 0; i < g_iters; ++i) {
        HMM h = c.load(g_img.data());
        if (!h) { g_fail++; continue; }
        auto ping = (int(*)(int))GetProcAddress((HMODULE)h, "StressPing");
        if (!ping || ping(i) != i + 1) g_fail++;
        if (!c.unload(h)) g_fail++; else g_ok++;
    }
    return 0;
}
int main(int argc, char** argv) {
    if (argc < 4) return 2;
    for (int i = 0; i < 2; ++i) {
        g_c[i].m = LoadLibraryA(argv[1 + i]);
        if (!g_c[i].m) { printf("load %d failed %lu\n", i, GetLastError()); return 1; }
        g_c[i].load = (HMM(WINAPI*)(PVOID))GetProcAddress(g_c[i].m, "LoadLibraryMemory");
        g_c[i].unload = (BOOL(WINAPI*)(HMM))GetProcAddress(g_c[i].m, "FreeLibraryMemory");
    }
    FILE* f = fopen(argv[3], "rb"); if (!f) return 1;
    fseek(f, 0, SEEK_END); g_img.resize(ftell(f)); fseek(f, 0, SEEK_SET);
    fread(g_img.data(), 1, g_img.size(), f); fclose(f);

    // Both copies initialize on first load. Do that before the cross-copy check,
    // or an uninitialized B refuses for that reason and the check proves nothing.
    for (int i = 0; i < 2; ++i) {
        HMM w = g_c[i].load(g_img.data());
        if (!w || !g_c[i].unload(w)) { printf("FAIL: warm-up of copy %c\n", 'A' + i); return 1; }
    }

    // cross-copy: B must not accept A's module
    HMM a = g_c[0].load(g_img.data());
    if (!a) { printf("FAIL: initial load\n"); return 1; }
    SetLastError(0);
    BOOL crossFree = g_c[1].unload(a);
    DWORD crossErr = GetLastError();
    printf("copy B freeing copy A's module: %s (error %lu)\n", crossFree ? "ACCEPTED" : "refused", crossErr);
    BOOL ownFree = crossFree ? TRUE : g_c[0].unload(a);
    printf("copy A freeing its own module:  %s\n", ownFree ? "ok" : "FAILED");

    HANDLE t[8];
    for (int i = 0; i < 8; ++i) t[i] = CreateThread(0, 0, worker, (LPVOID)(INT_PTR)i, 0, 0);
    WaitForMultipleObjects(8, t, TRUE, INFINITE);
    printf("cycles ok=%d failures=%d\n", g_ok.load(), g_fail.load());
    bool pass = !g_fail && ownFree && (argc > 4 ? crossFree : !crossFree);
    printf(pass ? "PASS\n" : "FAIL\n");
    return pass ? 0 : 1;
}
