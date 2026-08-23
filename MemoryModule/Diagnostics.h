#pragma once

//
// One call that says what actually loaded and what initialization decided.
//
// The exported LONG counters answer individual questions, but they do not answer
// the question that comes up first when something is wrong in a host process:
// *which copy of this library am I talking to, and did it agree with whatever was
// already here?*
//
// That matters because MemoryModulePP keeps its global state in a named section,
// `\BaseNamedObjects\MMPP*<hash>`, shared by every instance in the process. The
// first instance creates it; later ones find it already there and check versions.
// On a mismatch initialization returns STATUS_NOT_SUPPORTED and stops -- and
// until now said nothing about what it found or what it wanted. A stale DLL
// loaded from somewhere else on the path produces exactly that, and it looks
// identical to "the locator failed".
//
// So: MmQueryDiagnostics fills in the DLL's own path and build stamp, the
// version it is, the version it found in the shared section if there was one,
// and the real NTSTATUS from initialization. Everything else is the existing
// counters gathered into one place, because one downcall is easier to consume
// from a host than fifteen symbol lookups.
//

//
// Flags in MM_DIAGNOSTICS::Flags.
//
#define MM_DIAG_INITIALIZED         0x00000001  // initialization completed
#define MM_DIAG_SECTION_REUSED      0x00000002  // another instance had already created it
#define MM_DIAG_VERSION_MISMATCH    0x00000004  // ...and its version was not compatible
#define MM_DIAG_LOCK_LOCATED        0x00000008
#define MM_DIAG_LOCK_VERIFIED       0x00000010  // causality-proved, not just plausible
#define MM_DIAG_TLS_LOCATED         0x00000020
#define MM_DIAG_TLS_REFUSED         0x00000040  // located, not callable from this process
#define MM_DIAG_TLS_THUNK_BORROWED  0x00000080  // reached via a borrowed ARM64EC entry thunk

//
// Fixed-width throughout, and Size is set to sizeof() by the callee, so a host
// built against an older copy of this header can tell how much of the struct is
// meaningful instead of guessing.
//
typedef struct _MM_DIAGNOSTICS {
	ULONG Size;                     // sizeof(MM_DIAGNOSTICS), written by the callee
	ULONG Flags;                    // MM_DIAG_*
	LONG  InitStatus;               // NTSTATUS that initialization returned

	ULONG VersionMajor;             // what this DLL is
	ULONG VersionMinor;
	ULONG SharedVersionMajor;       // what was found in the shared section, 0 if none
	ULONG SharedVersionMinor;
	ULONG SharedRefCount;

	ULONG Features;                 // as LdrQuerySystemMemoryModuleFeatures

	ULONG DatatableLockRva;
	ULONG DatatableLockAgreement;   // donors agreeing; minimum accepted is 2
	ULONG DatatableLockAcquires;
	ULONG LoaderLockFailures;

	ULONG TlsHandleRva;
	ULONG TlsReleaseRva;
	ULONG TlsAgreement;             // anchors agreeing; 2 required

	ULONG NtdllTimeDateStamp;       // opaque build id of the ntdll in this process
	ULONG NtdllSizeOfImage;
	USHORT NtdllMachine;            // 0x8664 x64, 0xAA64 ARM64 -- as *this view* sees it
	USHORT Reserved;

	CHAR BuildStamp[32];            // __DATE__ " " __TIME__ of this DLL
	CHAR DllPath[520];              // full path of the DLL actually loaded, UTF-8
} MM_DIAGNOSTICS, * PMM_DIAGNOSTICS;

//
// Safe to call at any time, before or after initialization, and from any thread.
// Returns STATUS_INVALID_PARAMETER if Out is null or its Size field is smaller
// than the header this DLL was built against.
//
// The caller sets Out->Size to sizeof(MM_DIAGNOSTICS) as they know it; the callee
// fills at most that many bytes and overwrites Size with its own sizeof.
//
NTSTATUS NTAPI MmQueryDiagnostics(_Inout_ PMM_DIAGNOSTICS Out);

//
// Recorded by initialization so the above can report it. Not for general use.
//
extern "C" volatile LONG MmpInitStatus;
extern "C" volatile LONG MmpInitFlags;
extern "C" volatile LONG MmpSharedVersionMajor;
extern "C" volatile LONG MmpSharedVersionMinor;
extern "C" volatile LONG MmpSharedRefCount;
