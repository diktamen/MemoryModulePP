//
// Forced-contention ("unlucky") mode: instead of waiting for a bad interleaving,
// make one happen on every run, from both sides of LdrpModuleDatatableLock.
//
//   --hold-us <n>        MemoryModulePP spins <n> us inside its own datatable-lock
//                        sections, between splices (MmpTestHoldUs). ntdll's loads
//                        on the noise threads must then queue behind it; if our
//                        lock were not ntdll's, they would splice into a
//                        half-updated list instead and the walker would see it.
//
//   --stall-ntdll-ms <n> A hardware execution breakpoint on each noise thread, at
//   --stall-rva <hex>    ntdll internals given by RVA (up to two, from the PDB:
//                        LdrpInsertDataTableEntry, which ntdll runs holding the
//                        lock exclusive). The handler sleeps <n> ms there, so
//                        ntdll holds the lock while our loads try to take it. A
//                        load that took more than half the stall was blocked by
//                        it, which proves the exclusion rather than assuming it.
//
//   --hash-rva <hex>     ntdll!LdrpHashTable, so the integrity walker covers all
//                        32 buckets as well as the three module lists.
//
//   --name-noise <n>     Threads that look memory modules up by name while they
//                        are being loaded and unloaded: GetModuleHandle, and
//                        LoadLibrary + GetProcAddress + FreeLibrary, which makes
//                        ntdll take and drop references on our fabricated entry.
//
// See bench.h for how the harness is split.
//

#include "bench.h"

#include <cstdio>
#include <random>
#include <thread>

extern "C" NTSYSAPI NTSTATUS NTAPI RtlHashUnicodeString(PCUNICODE_STRING String, BOOLEAN CaseInSensitive,
    ULONG HashAlgorithm, PULONG HashValue);

int   g_holdUs = 0;
int   g_stallMs = 0;
ULONG g_stallRvas[2] = { 0, 0 };
int   g_stallRvaCount = 0;
ULONG g_hashRva = 0;
int   g_nameNoise = 0;
bool  g_nameNoLoad = false;
bool  g_nameCall = false;
LIST_ENTRY* g_hashTable = nullptr;

std::atomic<long long> g_ntdllStalls{ 0 };
std::atomic<long long> g_blockedLoads{ 0 };
std::atomic<long long> g_maxLoadUs{ 0 };
std::atomic<long long> g_blockedNoise{ 0 };
std::atomic<long long> g_maxNoiseUs{ 0 };
std::atomic<long long> g_nameGmhHits{ 0 };
std::atomic<long long> g_nameLoadHits{ 0 };
std::atomic<long long> g_nameOps{ 0 };
std::atomic<long long> g_namePingFailures{ 0 };

static ULONG_PTR s_stallAddr[2] = { 0, 0 };

static LONG CALLBACK StallHandler(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
#if defined(_M_X64)
    ULONG_PTR ip = ep->ContextRecord->Rip;
#else
    ULONG_PTR ip = ep->ContextRecord->Pc;
#endif
    if (ip == 0 || (ip != s_stallAddr[0] && ip != s_stallAddr[1])) return EXCEPTION_CONTINUE_SEARCH;

    //
    // ntdll is inside its locked section right now. Sleeping here holds
    // LdrpModuleDatatableLock exclusive for the whole stall.
    //
    g_ntdllStalls.fetch_add(1);
    Sleep(g_stallMs);

#if defined(_M_X64)
    ep->ContextRecord->EFlags |= 0x10000;  // RF: resume without re-hitting the breakpoint
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

void UpdateMax(std::atomic<long long>& max, long long v) {
    long long cur = max.load();
    while (v > cur && !max.compare_exchange_weak(cur, v)) {}
}

long long NowUs() {
    static LARGE_INTEGER freq = [] { LARGE_INTEGER f; QueryPerformanceFrequency(&f); return f; }();
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return now.QuadPart * 1000000 / freq.QuadPart;
}

bool UnluckySetup(HMODULE mm) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    if (g_holdUs) {
        auto hold = (volatile LONG*)GetProcAddress(mm, "MmpTestHoldUs");
        if (!hold) {
            fprintf(stderr, "--hold-us: this MemoryModule build does not export MmpTestHoldUs\n");
            return false;
        }
        *hold = g_holdUs;
    }

    if (g_hashRva) {
        g_hashTable = (LIST_ENTRY*)((BYTE*)ntdll + g_hashRva);
        auto rva = (volatile LONG*)GetProcAddress(mm, "MmpLdrpHashTableRva");
        if (rva) {
            printf("  hash table: walker uses ntdll+0x%lX, MemoryModulePP located ntdll+0x%lX%s\n",
                g_hashRva, (unsigned long)*rva,
                (ULONG)*rva == g_hashRva ? " (agree)" : *rva ? " (DISAGREE)" : " (not located)");
        }
    }

    if (g_stallMs) {
#if !defined(_M_X64)
        fprintf(stderr, "--stall-ntdll-ms is implemented for x64 only\n");
        return false;
#else
        if (g_stallRvaCount == 0) {
            fprintf(stderr, "--stall-ntdll-ms needs at least one --stall-rva\n");
            return false;
        }
        for (int i = 0; i < g_stallRvaCount; ++i) s_stallAddr[i] = (ULONG_PTR)ntdll + g_stallRvas[i];
        AddVectoredExceptionHandler(1, StallHandler);
#endif
    }
    return true;
}

//
// Debug registers cannot be loaded on the running thread itself, so a helper
// suspends the caller, sets DR0/DR1 and resumes it. Called by each noise thread
// on entry; loader threads are left without breakpoints so that only ntdll's
// own loads are stalled.
//
void ArmStallBreakpoints() {
#if defined(_M_X64)
    if (!g_stallMs) return;
    HANDLE self = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self,
        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, 0)) return;
    std::thread helper([self] {
        if (SuspendThread(self) == (DWORD)-1) return;
        CONTEXT c = {};
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(self, &c)) {
            c.Dr0 = s_stallAddr[0];
            c.Dr1 = s_stallAddr[1];
            // L0/L1 enable; RW=00 (instruction execution), LEN=00
            c.Dr7 = (s_stallAddr[0] ? 0x1 : 0) | (s_stallAddr[1] ? 0x4 : 0);
            SetThreadContext(self, &c);
        }
        ResumeThread(self);
        });
    helper.join();
    CloseHandle(self);
#endif
}

void NameNoiseThread(int index, int loaderThreads, const char* pingExport) {
    std::mt19937 rng((unsigned)(GetTickCount64() ^ (index * 2246822519u) ^ 0x27d4eb2fu));
    std::uniform_int_distribution<int> pickName(0, loaderThreads);   // == loaderThreads: the shared name
    std::uniform_int_distribution<int> pickOp(0, 3);
    std::uniform_int_distribution<int> nap(0, 2);

    while (!g_stop.load()) {
        int k = pickName(rng);
        std::wstring name = (k == loaderThreads) ? std::wstring(L"stress_shared.dll")
            : (L"stress_" + std::to_wstring(k) + L".dll");
        g_nameOps.fetch_add(1);

        if (g_nameNoLoad || pickOp(rng) != 0) {
            if (GetModuleHandleW(name.c_str())) g_nameGmhHits.fetch_add(1);
        }
        else {
            //
            // System32 only, so a name that is not loaded right now fails fast
            // instead of searching the path. A loaded memory module is found by
            // name first, and ntdll then references and releases our entry.
            //
            HMODULE h = LoadLibraryExW(name.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (h) {
                g_nameLoadHits.fetch_add(1);
                //
                // Calling into the module is only safe while its owner keeps it
                // loaded, which this thread cannot know: the owner's unload is
                // final for a memory module, whatever references ntdll holds.
                // Off by default; --name-call shows that hazard.
                //
                if (g_nameCall) {
                    auto ping = (PFN_StressPing)GetProcAddress(h, pingExport);
                    if (!ping || ping(7) != 8) g_namePingFailures.fetch_add(1);
                }
                FreeLibrary(h);
            }
        }
        Sleep(nap(rng));
    }
}

//
// The 32 LdrpHashTable buckets: links consistent, and every entry in the bucket
// its base name hashes to. Called by the integrity walker under the datatable
// lock (shared), like the module-list walk.
//
bool CheckHashTable(std::string& detail) {
    if (!g_hashTable) return true;
    const size_t kHashLinks = 0x70, kBaseDllName = 0x58;   // _LDR_DATA_TABLE_ENTRY, 64-bit

    for (ULONG b = 0; b < 32; ++b) {
        LIST_ENTRY* head = &g_hashTable[b];
        int count = 0;
        for (LIST_ENTRY* e = head->Flink; e != head; e = e->Flink) {
            char buf[256];
            if (++count > 4096) {
                sprintf_s(buf, "LdrpHashTable[%lu]: walk exceeded 4096 nodes", b);
                detail = buf;
                return false;
            }
            if (!e->Flink || !e->Blink || e->Flink->Blink != e || e->Blink->Flink != e) {
                sprintf_s(buf, "LdrpHashTable[%lu]: node %p has inconsistent links (Flink=%p Blink=%p)",
                    b, (void*)e, (void*)e->Flink, (void*)e->Blink);
                detail = buf;
                return false;
            }
            auto name = (UNICODE_STRING*)((BYTE*)e - kHashLinks + kBaseDllName);
            ULONG hash = 0;
            RtlHashUnicodeString(name, TRUE, 0, &hash);
            if ((hash & 31) != b) {
                sprintf_s(buf, "LdrpHashTable[%lu]: entry %.*ls hashes to bucket %lu",
                    b, (int)(name->Length / 2), name->Buffer, hash & 31);
                detail = buf;
                return false;
            }
        }
    }
    return true;
}

//
// After every thread has stopped: no memory module may be left in any list or
// bucket. A leftover means an unload unlinked from some structures but not all.
//
struct UNLUCKY_PEB_LDR_DATA {   // the leading fields of PEB_LDR_DATA
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
};

bool CheckNoLeftovers(std::string& detail) {
    auto ldr = (UNLUCKY_PEB_LDR_DATA*)NtCurrentTeb()->ProcessEnvironmentBlock->Ldr;
    const size_t kBaseDllName = 0x58;
    for (LIST_ENTRY* e = ldr->InLoadOrderModuleList.Flink; e != &ldr->InLoadOrderModuleList; e = e->Flink) {
        auto name = (UNICODE_STRING*)((BYTE*)e + kBaseDllName);
        if (name->Buffer && name->Length >= 14 && _wcsnicmp(name->Buffer, L"stress_", 7) == 0) {
            detail = "memory module still in InLoadOrderModuleList after every unload: " +
                std::string(name->Buffer, name->Buffer + name->Length / 2);
            return false;
        }
    }
    if (g_hashTable) {
        const size_t kHashLinks = 0x70;
        for (ULONG b = 0; b < 32; ++b) {
            for (LIST_ENTRY* e = g_hashTable[b].Flink; e != &g_hashTable[b]; e = e->Flink) {
                auto name = (UNICODE_STRING*)((BYTE*)e - kHashLinks + kBaseDllName);
                if (name->Buffer && name->Length >= 14 && _wcsnicmp(name->Buffer, L"stress_", 7) == 0) {
                    detail = "memory module still in LdrpHashTable after every unload: " +
                        std::string(name->Buffer, name->Buffer + name->Length / 2);
                    return false;
                }
            }
        }
    }
    return true;
}

void PrintUnluckyResults() {
    if (g_holdUs)
        printf("  forced hold       : %d us per splice section; noise loads blocked by it: %lld (max %lld us)\n",
            g_holdUs, g_blockedNoise.load(), g_maxNoiseUs.load());
    if (g_stallMs)
        printf("  ntdll stalls      : %lld x %d ms inside the lock; our loads blocked by them: %lld (max %lld us)\n",
            g_ntdllStalls.load(), g_stallMs, g_blockedLoads.load(), g_maxLoadUs.load());
    if (g_nameNoise)
        printf("  name lookups      : %lld ops, GetModuleHandle hits %lld, LoadLibrary-by-name hits %lld, ping failures %lld\n",
            g_nameOps.load(), g_nameGmhHits.load(), g_nameLoadHits.load(), g_namePingFailures.load());
}
