// Many MemoryModulePP copies in one process.
//
// twocopy.cpp with the count turned up: a host, its plugins and their plugins
// can each bring a copy of the library. Every DLL given here is one copy, built
// under its own MMPP_NAMESPACE (stress\build-copies.cmd makes them). All of them
// load, ping and unload the TLS payload at once, from --threads threads each.
//
// The copies are deliberately NOT warmed up first. Every thread waits on one
// event and they are released together, so all copies run their first-use
// initialization -- locating ntdll's lock and TLS helpers, the causality check,
// and on emulated x64 the entry-thunk patch in ntdll's .text -- against each
// other. That window exists once per process, so run this in a loop to sample
// it more than once.
//
// Afterwards every copy is asked to free a module every other copy mapped, and
// must refuse.
//
//   manycopy <payload> [--threads N] [--iters N] <dll> <dll> ...
//
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <atomic>

typedef void* HMM;
struct Copy {
    const char* path; HMODULE m;
    HMM (WINAPI *load)(PVOID); BOOL (WINAPI *unload)(HMM);
    std::atomic<int> ok{0}, fail{0};
};
static std::vector<char> g_img;
static std::vector<Copy*> g_copies;
static int g_iters = 500, g_threads = 2;
static HANDLE g_go;

static DWORD WINAPI worker(LPVOID p) {
    Copy& c = *(Copy*)p;
    WaitForSingleObject(g_go, INFINITE);
    for (int i = 0; i < g_iters; ++i) {
        HMM h = c.load(g_img.data());
        if (!h) { c.fail++; continue; }
        auto ping = (int(*)(int))GetProcAddress((HMODULE)h, "StressPing");
        if (!ping || ping(i) != i + 1) c.fail++;
        if (!c.unload(h)) c.fail++; else c.ok++;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 3) { printf("usage: %s <payload> [--threads N] [--iters N] <dll>...\n", argv[0]); return 2; }
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) { g_threads = atoi(argv[++i]); continue; }
        if (!strcmp(argv[i], "--iters") && i + 1 < argc) { g_iters = atoi(argv[++i]); continue; }
        Copy* c = new Copy; c->path = argv[i];
        c->m = LoadLibraryA(argv[i]);
        if (!c->m) { printf("FAIL: cannot load %s (error %lu)\n", argv[i], GetLastError()); return 1; }
        c->load = (HMM(WINAPI*)(PVOID))GetProcAddress(c->m, "LoadLibraryMemory");
        c->unload = (BOOL(WINAPI*)(HMM))GetProcAddress(c->m, "FreeLibraryMemory");
        if (!c->load || !c->unload) { printf("FAIL: %s lacks the exports\n", argv[i]); return 1; }
        for (Copy* o : g_copies) if (o->m == c->m) { printf("FAIL: %s is the same module as %s\n", argv[i], o->path); return 1; }
        g_copies.push_back(c);
    }
    FILE* f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL: cannot read %s\n", argv[1]); return 1; }
    fseek(f, 0, SEEK_END); g_img.resize(ftell(f)); fseek(f, 0, SEEK_SET);
    fread(g_img.data(), 1, g_img.size(), f); fclose(f);

    g_go = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    std::vector<HANDLE> threads;
    for (Copy* c : g_copies)
        for (int t = 0; t < g_threads; ++t) threads.push_back(CreateThread(0, 0, worker, c, 0, 0));
    DWORD t0 = GetTickCount();
    SetEvent(g_go);
    for (HANDLE h : threads) WaitForSingleObject(h, INFINITE);
    DWORD ms = GetTickCount() - t0;

    int ok = 0, fail = 0;
    for (Copy* c : g_copies) { ok += c->ok; fail += c->fail; if (c->fail) printf("  %s: %d failures\n", c->path, c->fail.load()); }

    // Every copy must refuse every other copy's module, and free its own.
    int accepted = 0, refused = 0, ownFail = 0;
    for (Copy* a : g_copies) {
        HMM h = a->load(g_img.data());
        if (!h) { ownFail++; continue; }
        bool freed = false;
        for (Copy* b : g_copies) {
            if (b == a) continue;
            if (b->unload(h)) { accepted++; freed = true; printf("  %s freed a module of %s\n", b->path, a->path); break; }
            refused++;
        }
        if (!freed && !a->unload(h)) ownFail++;
    }

    printf("%d copies x %d threads x %d iters in %lu ms: cycles ok=%d failures=%d\n",
        (int)g_copies.size(), g_threads, g_iters, ms, ok, fail);
    printf("cross-copy frees: %d refused, %d accepted; own-module failures: %d\n", refused, accepted, ownFail);
    bool pass = !fail && !accepted && !ownFail && ok == (int)g_copies.size() * g_threads * g_iters;
    printf(pass ? "PASS\n" : "FAIL\n");
    return pass ? 0 : 1;
}
