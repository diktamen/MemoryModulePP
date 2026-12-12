#pragma once

typedef HMODULE(WINAPI* MM_IAT_RESOLVER_ENTRY)(LPCSTR lpModuleName);
typedef BOOL(WINAPI* MM_IAT_FREE_ENTRY)(HMODULE hModule);

typedef struct _MM_IAT_RESOLVER {

	LIST_ENTRY InMmpIatResolverList;

	MM_IAT_RESOLVER_ENTRY LoadLibraryProv;
	MM_IAT_FREE_ENTRY FreeLibraryProv;

	DWORD ReferenceCount;

}MM_IAT_RESOLVER, * PMM_IAT_RESOLVER;

VOID MemoryFreeImportTable(_In_ PMEMORYMODULE hMemoryModule);

//
// Imports and the loader lock.
//
// ntdll's order is load owner first, loader lock second, and a LoadLibrary of a
// DLL that is not loaded yet, or a FreeLibrary of a last reference, becomes
// load owner. Either one made with the loader lock already held from outside a
// DllMain takes the two in the opposite order and deadlocks against a thread
// that is mid-LoadLibrary. So:
//
//   MemoryPreloadImports     loads everything the image imports, from the image
//                            as a file, before the loader lock is taken. The
//                            LoadLibrary calls import resolution makes under
//                            the lock then find every DLL loaded and only add a
//                            reference.
//   MemoryDetachImportTable  takes a module's import handles off it under the
//                            lock, to be released once the lock is dropped.
//   MemoryReleaseImportHandles  releases either list. Call with no lock held.
//
VOID MemoryPreloadImports(
	_In_ LPVOID BufferAddress,
	_Out_ PVOID* HandleList,
	_Out_ DWORD* HandleCount
);

VOID MemoryDetachImportTable(
	_In_ PMEMORYMODULE hMemoryModule,
	_Out_ PVOID* HandleList,
	_Out_ DWORD* HandleCount
);

VOID MemoryReleaseImportHandles(
	_In_opt_ PVOID HandleList,
	_In_ DWORD HandleCount
);

NTSTATUS MemoryResolveImportTable(
	_In_ LPBYTE base,
	_In_ PIMAGE_NT_HEADERS lpNtHeaders,
	_In_ PMEMORYMODULE hMemoryModule
);

HANDLE WINAPI MmRegisterImportTableResolver(
	_In_ MM_IAT_RESOLVER_ENTRY LoadLibraryProv,
	_In_ MM_IAT_FREE_ENTRY FreeLibraryProv
);

_Success_(return)
BOOL WINAPI MmRemoveImportTableResolver(_In_ HANDLE hMmIatResolver);
