/* Two MemoryModulePP builds with different versions, one process.
 * The second one to initialize must report VERSION-MISMATCH rather than an
 * unexplained STATUS_NOT_SUPPORTED. */
#include <windows.h>
#include <stdio.h>

typedef LONG NTSTATUS;
typedef struct { ULONG Size, Flags; LONG InitStatus;
    ULONG VerMaj, VerMin, ShMaj, ShMin, ShRef, Features;
    ULONG LockRva, LockAgree, LockAcq, LLFails;
    ULONG TlsH, TlsR, TlsAgree;
    ULONG NtStamp, NtSize; USHORT NtMachine, Rsv;
    CHAR Build[32]; CHAR Path[520]; } DIAG;

static void show(const char *tag, HMODULE m) {
    NTSTATUS (NTAPI *init)(void)      = (void*)GetProcAddress(m, "MmInitialize");
    NTSTATUS (NTAPI *q)(DIAG*)        = (void*)GetProcAddress(m, "MmQueryDiagnostics");
    DIAG d; NTSTATUS st;
    if (!init || !q) { printf("%s: missing exports\n", tag); return; }
    st = init();
    memset(&d, 0, sizeof d); d.Size = sizeof d;
    if (q(&d) < 0) { printf("%s: query failed\n", tag); return; }
    printf("%s: MmInitialize -> 0x%08lX   v%lu.%lu  flags=0x%02lX%s%s\n",
        tag, (ULONG)st, (ULONG)d.VerMaj, (ULONG)(d.VerMin & 0x7FFF), (ULONG)d.Flags,
        (d.Flags & 0x2) ? " section-reused" : "",
        (d.Flags & 0x4) ? "  <== VERSION-MISMATCH" : "");
    if (d.Flags & 0x2)
        printf("%s:   shared section is v%lu.%lu (refcount %lu); we are v%lu.%lu\n", tag,
            (ULONG)d.ShMaj, (ULONG)(d.ShMin & 0x7FFF), (ULONG)d.ShRef,
            (ULONG)d.VerMaj, (ULONG)(d.VerMin & 0x7FFF));
    printf("%s:   %s\n", tag, d.Path);
}

int main(int argc, char **argv) {
    HMODULE a, b;
    if (argc < 3) { printf("usage: %s <dll-a> <dll-b>\n", argv[0]); return 2; }
    a = LoadLibraryA(argv[1]); b = LoadLibraryA(argv[2]);
    if (!a || !b) { printf("load failed: a=%p b=%p err=%lu\n", (void*)a, (void*)b, GetLastError()); return 1; }
    show("A", a);
    show("B", b);
    return 0;
}
