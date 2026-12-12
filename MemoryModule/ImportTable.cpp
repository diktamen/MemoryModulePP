#include "stdafx.h"

typedef struct _MMP_IAT_HANDLE {

	HMODULE hModule;
	PMM_IAT_RESOLVER lpResolver;

}MMP_IAT_HANDLE, * PMMP_IAT_HANDLE;

HMODULE MmpLoadLibraryA(
	_In_ LPCSTR lpModuleName,
	_Out_ PMM_IAT_RESOLVER* lpModuleResolver) {

	HMODULE hModule = nullptr;
	PMM_IAT_RESOLVER resolver = nullptr;

	EnterCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);

	PLIST_ENTRY lpResolver = MmpGlobalDataPtr->MmpIat->MmpIatResolverList.Flink;
	while (lpResolver != &MmpGlobalDataPtr->MmpIat->MmpIatResolverList) {
		PMM_IAT_RESOLVER entry = CONTAINING_RECORD(lpResolver, MM_IAT_RESOLVER, MM_IAT_RESOLVER::InMmpIatResolverList);

		hModule = entry->LoadLibraryProv(lpModuleName);
		if (hModule) {
			resolver = entry;
			++entry->ReferenceCount;
			break;
		}

		lpResolver = lpResolver->Flink;
	}

	LeaveCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);

	*lpModuleResolver = resolver;
	return hModule;
}

//
// The same walk as MmpLoadLibraryA, for a caller that does not hold the loader
// lock. The resolver list lock is not held across the provider call: a provider
// that really loads a DLL takes the loader lock, and the load path takes the
// loader lock first and this lock second. The entry being called is kept in the
// list by its reference count, which MmRemoveImportTableResolver honours.
//
static HMODULE MmpLoadLibraryUnlockedA(
	_In_ LPCSTR lpModuleName,
	_Out_ PMM_IAT_RESOLVER* lpModuleResolver) {

	HMODULE hModule = nullptr;
	PMM_IAT_RESOLVER entry = nullptr;
	PRTL_CRITICAL_SECTION lock = &MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock;
	PLIST_ENTRY head = &MmpGlobalDataPtr->MmpIat->MmpIatResolverList;

	EnterCriticalSection(lock);

	PLIST_ENTRY cur = head->Flink;
	while (cur != head) {
		entry = CONTAINING_RECORD(cur, MM_IAT_RESOLVER, MM_IAT_RESOLVER::InMmpIatResolverList);
		++entry->ReferenceCount;

		LeaveCriticalSection(lock);
		hModule = entry->LoadLibraryProv(lpModuleName);
		EnterCriticalSection(lock);

		if (hModule) break;

		cur = entry->InMmpIatResolverList.Flink;
		--entry->ReferenceCount;
		entry = nullptr;
	}

	LeaveCriticalSection(lock);

	*lpModuleResolver = hModule ? entry : nullptr;
	return hModule;
}

//
// File offset of an RVA in an image that is still laid out as a file.
//
static LPBYTE MmpRawImageRvaToVa(
	_In_ LPBYTE buffer,
	_In_ PIMAGE_NT_HEADERS headers,
	_In_ DWORD rva) {

	if (rva < headers->OptionalHeader.SizeOfHeaders) return buffer + rva;

	PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(headers);
	for (WORD i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section) {
		if (rva >= section->VirtualAddress && rva - section->VirtualAddress < section->SizeOfRawData) {
			return buffer + section->PointerToRawData + (rva - section->VirtualAddress);
		}
	}
	return nullptr;
}

VOID MemoryPreloadImports(
	_In_ LPVOID BufferAddress,
	_Out_ PVOID* HandleList,
	_Out_ DWORD* HandleCount) {

	*HandleList = nullptr;
	*HandleCount = 0;

	__try {
		LPBYTE buffer = (LPBYTE)BufferAddress;
		PIMAGE_NT_HEADERS headers = RtlImageNtHeader(BufferAddress);
		if (!headers || headers->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC) __leave;

		PIMAGE_DATA_DIRECTORY dir = &headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
		if (!dir->VirtualAddress || !dir->Size) __leave;

		PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)MmpRawImageRvaToVa(buffer, headers, dir->VirtualAddress);
		if (!importDesc) __leave;

		DWORD count = 0;
		while (importDesc[count].Name && count < 4096) ++count;
		if (!count) __leave;

		PMMP_IAT_HANDLE handles = (PMMP_IAT_HANDLE)RtlAllocateHeap(NtCurrentPeb()->ProcessHeap, HEAP_ZERO_MEMORY, sizeof(MMP_IAT_HANDLE) * count);
		if (!handles) __leave;
		*HandleList = handles;

		for (DWORD i = 0; i < count; ++i) {
			LPCSTR name = (LPCSTR)MmpRawImageRvaToVa(buffer, headers, importDesc[i].Name);
			if (!name) continue;

			//
			// A name nobody can load is not an error here. The load proper asks
			// again and reports it.
			//
			PMM_IAT_RESOLVER resolver;
			HMODULE handle = MmpLoadLibraryUnlockedA(name, &resolver);
			if (handle) {
				handles[*HandleCount].hModule = handle;
				handles[*HandleCount].lpResolver = resolver;
				++*HandleCount;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
	}
}

VOID MemoryDetachImportTable(
	_In_ PMEMORYMODULE hMemoryModule,
	_Out_ PVOID* HandleList,
	_Out_ DWORD* HandleCount) {

	*HandleList = hMemoryModule->hModulesList;
	*HandleCount = hMemoryModule->dwModulesCount;
	hMemoryModule->hModulesList = nullptr;
	hMemoryModule->dwModulesCount = 0;
}

VOID MemoryReleaseImportHandles(
	_In_opt_ PVOID HandleList,
	_In_ DWORD HandleCount) {

	if (!HandleList) return;

	//
	// As in MmpLoadLibraryUnlockedA, the list lock is not held across the
	// provider: FreeLibrary of a last reference takes the loader lock.
	//
	PMMP_IAT_HANDLE list = (PMMP_IAT_HANDLE)HandleList;
	for (DWORD i = 0; i < HandleCount; ++i) {
		auto entry = list[i];
		entry.lpResolver->FreeLibraryProv(entry.hModule);

		EnterCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);
		--entry.lpResolver->ReferenceCount;
		LeaveCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);
	}

	RtlFreeHeap(NtCurrentPeb()->ProcessHeap, 0, HandleList);
}

VOID MemoryFreeImportTable(_In_ PMEMORYMODULE hMemoryModule) {
	PVOID list;
	DWORD count;
	MemoryDetachImportTable(hMemoryModule, &list, &count);
	MemoryReleaseImportHandles(list, count);
}

NTSTATUS MemoryResolveImportTable(
	_In_ LPBYTE base,
	_In_ PIMAGE_NT_HEADERS lpNtHeaders,
	_In_ PMEMORYMODULE hMemoryModule) {
	NTSTATUS status = STATUS_SUCCESS;
	PIMAGE_IMPORT_DESCRIPTOR importDesc = nullptr;
	DWORD count = 0;

	do {
		__try {
			PIMAGE_DATA_DIRECTORY dir = &lpNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
			PIMAGE_IMPORT_DESCRIPTOR iat = nullptr;

			if (dir && dir->Size) {
				iat = importDesc = PIMAGE_IMPORT_DESCRIPTOR(lpNtHeaders->OptionalHeader.ImageBase + dir->VirtualAddress);
			}

			if (iat) {
				while (iat->Name) {
					++count;
					++iat;
				}
			}

			if (importDesc && count) {
				PMMP_IAT_HANDLE handles = (PMMP_IAT_HANDLE)RtlAllocateHeap(NtCurrentPeb()->ProcessHeap, HEAP_ZERO_MEMORY, sizeof(MMP_IAT_HANDLE) * count);
				hMemoryModule->hModulesList = handles;
				if (!hMemoryModule->hModulesList) {
					status = STATUS_NO_MEMORY;
					break;
				}

				for (DWORD i = 0; i < count; ++i, ++importDesc) {
					uintptr_t* thunkRef;
					FARPROC* funcRef;
					PMM_IAT_RESOLVER resolver;
					HMODULE handle = MmpLoadLibraryA((LPCSTR)(base + importDesc->Name), &resolver);

					if (!handle) {
						status = STATUS_DLL_NOT_FOUND;
						break;
					}

					handles[hMemoryModule->dwModulesCount].hModule = handle;
					handles[hMemoryModule->dwModulesCount++].lpResolver = resolver;
					thunkRef = (uintptr_t*)(base + (importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk));
					funcRef = (FARPROC*)(base + importDesc->FirstThunk);
					while (*thunkRef) {
						*funcRef = GetProcAddress(
							handle,
							IMAGE_SNAP_BY_ORDINAL(*thunkRef) ? (LPCSTR)IMAGE_ORDINAL(*thunkRef) : (LPCSTR)PIMAGE_IMPORT_BY_NAME(base + (*thunkRef))->Name
						);
						if (!*funcRef) {
							status = STATUS_ENTRYPOINT_NOT_FOUND;
							break;
						}
						++thunkRef;
						++funcRef;
					}

					if (!NT_SUCCESS(status))break;
				}

			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			status = GetExceptionCode();
		}
	} while (false);

	if (!NT_SUCCESS(status)) {
		MemoryFreeImportTable(hMemoryModule);
	}

	return status;
}

HANDLE WINAPI MmRegisterImportTableResolver(
	_In_ MM_IAT_RESOLVER_ENTRY LoadLibraryProv,
	_In_ MM_IAT_FREE_ENTRY FreeLibraryProv) {

	HANDLE heap = RtlProcessHeap();
	PMM_IAT_RESOLVER resolver = (PMM_IAT_RESOLVER)RtlAllocateHeap(heap, 0, sizeof(MM_IAT_RESOLVER));

	if (resolver) {
		EnterCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);

		resolver->ReferenceCount = 1;
		resolver->LoadLibraryProv = LoadLibraryProv;
		resolver->FreeLibraryProv = FreeLibraryProv;
		InsertTailList(&MmpGlobalDataPtr->MmpIat->MmpIatResolverList, &resolver->InMmpIatResolverList);

		LeaveCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);
	}

	return resolver;
}

_Success_(return)
BOOL WINAPI MmRemoveImportTableResolver(_In_ HANDLE hMmIatResolver) {

	HANDLE heap = RtlProcessHeap();

	if (hMmIatResolver == &MmpGlobalDataPtr->MmpIat->MmpIatResolverHead) {
		return FALSE;
	}

	PMM_IAT_RESOLVER resolver = CONTAINING_RECORD(hMmIatResolver, MM_IAT_RESOLVER, MM_IAT_RESOLVER::InMmpIatResolverList);

	EnterCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);

	if (resolver->ReferenceCount > 1) {
		LeaveCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);
		return FALSE;
	}

	RemoveEntryList(&resolver->InMmpIatResolverList);
	LeaveCriticalSection(&MmpGlobalDataPtr->MmpIat->MmpIatResolverListLock);

	return RtlFreeHeap(heap, 0, hMmIatResolver);
}
