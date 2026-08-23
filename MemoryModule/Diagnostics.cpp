#include "stdafx.h"
#include "Diagnostics.h"
#include "LoaderPrivate.h"

extern "C" volatile LONG MmpInitStatus = (LONG)STATUS_UNSUCCESSFUL;
extern "C" volatile LONG MmpInitFlags = 0;
extern "C" volatile LONG MmpSharedVersionMajor = 0;
extern "C" volatile LONG MmpSharedVersionMinor = 0;
extern "C" volatile LONG MmpSharedRefCount = 0;

//
// The path of the DLL this code is in -- not the process, and not whatever the
// host thinks it loaded. Resolved from the address of a function in this module,
// so it is right even when several copies are on the search path and the host is
// mistaken about which one won.
//
static VOID MmpOwnModulePath(_Out_writes_z_(Chars) CHAR* Out, _In_ SIZE_T Chars) {
	Out[0] = 0;

	HMODULE self = nullptr;
	if (!GetModuleHandleExW(
		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCWSTR)&MmpOwnModulePath, &self) || !self) return;

	WCHAR wide[MAX_PATH * 2];
	DWORD n = GetModuleFileNameW(self, wide, (DWORD)(sizeof(wide) / sizeof(wide[0])));
	if (!n || n >= sizeof(wide) / sizeof(wide[0])) return;

	WideCharToMultiByte(CP_UTF8, 0, wide, -1, Out, (int)Chars, nullptr, nullptr);
	Out[Chars - 1] = 0;
}

NTSTATUS NTAPI MmQueryDiagnostics(_Inout_ PMM_DIAGNOSTICS Out) {
	if (!Out) return STATUS_INVALID_PARAMETER;

	//
	// Probe the caller's buffer before touching it. This is a diagnostic that
	// will be called from hosts wiring up FFI by hand, so a bad pointer here
	// should be a status rather than a fault inside their process.
	//
	ULONG given;
	__try {
		given = Out->Size;
		if (given < sizeof(MM_DIAGNOSTICS)) {
			//
			// Caller was built against an older header. Tell them how big we are
			// so they can grow, and fill nothing: a partial struct whose layout
			// they do not know is worse than none.
			//
			Out->Size = sizeof(MM_DIAGNOSTICS);
			return STATUS_BUFFER_TOO_SMALL;
		}
		RtlZeroMemory(Out, sizeof(MM_DIAGNOSTICS));
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return STATUS_ACCESS_VIOLATION;
	}

	__try {
		Out->Size = sizeof(MM_DIAGNOSTICS);
		Out->Flags = (ULONG)MmpInitFlags;
		Out->InitStatus = MmpInitStatus;

		Out->VersionMajor = MEMORY_MODULE_MAJOR_VERSION;
		Out->VersionMinor = MEMORY_MODULE_MINOR_VERSION;
		Out->SharedVersionMajor = (ULONG)MmpSharedVersionMajor;
		Out->SharedVersionMinor = (ULONG)MmpSharedVersionMinor;
		Out->SharedRefCount = (ULONG)MmpSharedRefCount;

		//
		// Everything below depends on the global data existing. It does not, if
		// initialization never ran or was refused -- which is exactly the case
		// this call has to survive, so it is guarded rather than assumed.
		//
		if (MmpGlobalDataPtr) {
			Out->Features = MmpGlobalDataPtr->MmpFeatures;
		}

		Out->DatatableLockRva = (ULONG)MmpModuleDatatableLockRva;
		Out->DatatableLockAgreement = (ULONG)MmpModuleDatatableLockAgreement;
		Out->DatatableLockAcquires = (ULONG)MmpModuleDatatableLockAcquires;
		Out->LoaderLockFailures = (ULONG)MmpLoaderLockAcquireFailures;

		Out->TlsHandleRva = (ULONG)MmpTlsHandleRva;
		Out->TlsReleaseRva = (ULONG)MmpTlsReleaseRva;
		Out->TlsAgreement = (ULONG)MmpTlsAgreement;

		//
		// Which ntdll this process is actually talking to, by the same opaque
		// build id the probes report. Not a date -- these are reproducible-build
		// hashes -- but it identifies the binary, and Machine says which ARM64X
		// view we are in, which is the difference that decides whether TLS works.
		//
		HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
		if (ntdll) {
			PIMAGE_NT_HEADERS h = RtlImageNtHeader(ntdll);
			if (h) {
				Out->NtdllTimeDateStamp = h->FileHeader.TimeDateStamp;
				Out->NtdllSizeOfImage = h->OptionalHeader.SizeOfImage;
				Out->NtdllMachine = h->FileHeader.Machine;
			}
		}

		//
		// A per-compile identity. The cheapest way to answer "is the DLL in this
		// process the one I just built", which is the question a stale-copy
		// problem always reduces to.
		//
		static const CHAR stamp[] = __DATE__ " " __TIME__;
		SIZE_T n = sizeof(stamp) < sizeof(Out->BuildStamp) ? sizeof(stamp) : sizeof(Out->BuildStamp);
		RtlCopyMemory(Out->BuildStamp, stamp, n);
		Out->BuildStamp[sizeof(Out->BuildStamp) - 1] = 0;

		MmpOwnModulePath(Out->DllPath, sizeof(Out->DllPath));
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return STATUS_ACCESS_VIOLATION;
	}

	return STATUS_SUCCESS;
}
