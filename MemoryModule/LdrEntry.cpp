#include "stdafx.h"
#include <cstddef>

static void MmpTestHold();

static NTSTATUS RtlFreeDependencies(_In_ PLDR_DATA_TABLE_ENTRY_WIN10 LdrEntry) {
	_LDR_DDAG_NODE* DependentDdgeNode = nullptr;
	PLDR_DATA_TABLE_ENTRY_WIN10 ModuleEntry = nullptr;
	_LDRP_CSLIST* head = (decltype(head))LdrEntry->DdagNode->Dependencies, * entry = head;
	HANDLE heap = NtCurrentPeb()->ProcessHeap;
	BOOL IsWin8 = RtlIsWindowsVersionInScope(6, 2, 0, 6, 3, -1);
	if (!LdrEntry->DdagNode->Dependencies)return STATUS_SUCCESS;

	//find all dependencies and free
	do {
		DependentDdgeNode = entry->Dependent.DependentDdagNode;
		if (DependentDdgeNode->Modules.Flink->Flink != &DependentDdgeNode->Modules) __fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY);
		ModuleEntry = decltype(ModuleEntry)((size_t)DependentDdgeNode->Modules.Flink - offsetof(_LDR_DATA_TABLE_ENTRY_WIN8, NodeModuleLink));
		if (ModuleEntry->DdagNode != DependentDdgeNode) __fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY);
		if (!DependentDdgeNode->IncomingDependencies) __fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY);
		_LDRP_CSLIST::_LDRP_CSLIST_INCOMMING* _last = DependentDdgeNode->IncomingDependencies, * _entry = _last;
		_LDR_DDAG_NODE* CurrentDdagNode;
		ULONG State = 0;
		PVOID Cookies;

		//Acquire LoaderLock
		do {
			if (!NT_SUCCESS(LdrLockLoaderLock(LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY, &State, &Cookies))) __fastfail(FAST_FAIL_FATAL_APP_EXIT);
		} while (State != LDR_LOCK_LOADER_LOCK_DISPOSITION_LOCK_ACQUIRED);

		do {
			CurrentDdagNode = (decltype(CurrentDdagNode))((size_t)_entry->IncommingDdagNode & ~1);
			if (CurrentDdagNode == LdrEntry->DdagNode) {
				//node is head
				if (_entry == DependentDdgeNode->IncomingDependencies) {
					//only one node in list
					if (_entry->NextIncommingEntry == (PSINGLE_LIST_ENTRY)DependentDdgeNode->IncomingDependencies) {
						DependentDdgeNode->IncomingDependencies = nullptr;
					}
					else {
						//find the last node in the list
						PSINGLE_LIST_ENTRY i = _entry->NextIncommingEntry;
						while (i->Next != (PSINGLE_LIST_ENTRY)_entry)i = i->Next;
						i->Next = _entry->NextIncommingEntry;
						DependentDdgeNode->IncomingDependencies = (_LDRP_CSLIST::_LDRP_CSLIST_INCOMMING*)_entry->NextIncommingEntry;
					}
				}
				//node is not head
				else {
					_last->NextIncommingEntry = _entry->NextIncommingEntry;
				}
				break;
			}

			//save the last entry
			if (_last != _entry)_last = (decltype(_last))_last->NextIncommingEntry;
			_entry = (decltype(_entry))_entry->NextIncommingEntry;
		} while (_entry != _last);
		//free LoaderLock
		LdrUnlockLoaderLock(0, Cookies);
		entry = (decltype(entry))entry->Dependent.NextDependentEntry;

		//free it
		if (IsWin8) {
			//Update win8 dep count
			_LDR_DDAG_NODE_WIN8* win8_node = (decltype(win8_node))ModuleEntry->DdagNode;
			if (!win8_node->DependencyCount)__fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY);
			--win8_node->DependencyCount;
			if (!ModuleEntry->DdagNode->LoadCount && win8_node->ReferenceCount == 1 && !win8_node->DependencyCount) {
				win8_node->LoadCount = 1;
				LdrUnloadDll(ModuleEntry->DllBase);
			}
		}
		else {
			LdrUnloadDll(ModuleEntry->DllBase);
		}
		RtlFreeHeap(heap, 0, LdrEntry->DdagNode->Dependencies);

		//lookup next dependent.
		LdrEntry->DdagNode->Dependencies = (_LDRP_CSLIST::_LDRP_CSLIST_DEPENDENT*)(entry == head ? nullptr : entry);
	} while (entry != head);

	return STATUS_SUCCESS;
}

PLDR_DATA_TABLE_ENTRY NTAPI RtlAllocateDataTableEntry(_In_ PVOID BaseAddress) {
	PLDR_DATA_TABLE_ENTRY LdrEntry = nullptr;
	PIMAGE_NT_HEADERS NtHeader;
	HANDLE heap = NtCurrentPeb()->ProcessHeap;

	/* Make sure the header is valid */
	if (NtHeader = RtlImageNtHeader(BaseAddress)) {
		/* Allocate an entry */
		LdrEntry = (PLDR_DATA_TABLE_ENTRY)RtlAllocateHeap(heap, HEAP_ZERO_MEMORY, MmpGlobalDataPtr->LdrDataTableEntrySize);
	}

	/* Return the entry */
	return LdrEntry;
}

BOOL NTAPI RtlInitializeLdrDataTableEntry(
	_Out_ PLDR_DATA_TABLE_ENTRY LdrEntry,
	_In_ DWORD dwFlags,
	_In_ PVOID BaseAddress,
	_In_ UNICODE_STRING& DllBaseName,
	_In_ UNICODE_STRING& DllFullName) {
	RtlZeroMemory(LdrEntry, MmpGlobalDataPtr->LdrDataTableEntrySize);
	PIMAGE_NT_HEADERS headers = RtlImageNtHeader(BaseAddress);
	if (!headers)return FALSE;
	HANDLE heap = NtCurrentPeb()->ProcessHeap;
	bool FlagsProcessed = false;

	//
	// The entry's identity, set before anything publishes it anywhere.
	//
	// These used to live at the bottom of the switch, in the xp case that every
	// path falls through to -- which put them *after* the base-address index
	// insert in the win8 case. The index is a red-black tree keyed on DllBase,
	// so it was being handed a node whose key was still zero, and ntdll's own
	// search compares against that key. An earlier note claimed the datatable
	// lock covered the window; it does not. The lock is released at the end of
	// the insert block and DllBase was assigned well after that, so another
	// thread's loader could take the lock, walk the tree, and read the zero.
	//
	// Nothing below depends on them being late, so they are set once, here.
	//
	LdrEntry->DllBase = BaseAddress;
	LdrEntry->SizeOfImage = headers->OptionalHeader.SizeOfImage;
	LdrEntry->TimeDateStamp = headers->FileHeader.TimeDateStamp;
	LdrEntry->BaseDllName = DllBaseName;
	LdrEntry->FullDllName = DllFullName;
	LdrEntry->EntryPoint = (PLDR_INIT_ROUTINE)((size_t)BaseAddress + headers->OptionalHeader.AddressOfEntryPoint);
	LdrEntry->ObsoleteLoadCount = 1;

	bool CorImage = false, CorIL = false;
	auto& com = headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
	if (com.Size && com.VirtualAddress) {
		CorImage = true;

		auto cor = PIMAGE_COR20_HEADER(LPBYTE(BaseAddress) + com.VirtualAddress);
		if (cor->Flags & ReplacesCorHdrNumericDefines::COMIMAGE_FLAGS_ILONLY) {
			CorIL = true;
		}
	}

	switch (MmpGlobalDataPtr->WindowsVersion) {
	case WINDOWS_VERSION::win11: {
		auto entry = (PLDR_DATA_TABLE_ENTRY_WIN11)LdrEntry;
		entry->CheckSum = headers->OptionalHeader.CheckSum;
	}
		
	case WINDOWS_VERSION::win10:
	case WINDOWS_VERSION::win10_1:
	case WINDOWS_VERSION::win10_2: {
		auto entry = (PLDR_DATA_TABLE_ENTRY_WIN10)LdrEntry;
		entry->ReferenceCount = 1;
	}
	case WINDOWS_VERSION::win8:
	case WINDOWS_VERSION::winBlue: {
		auto entry = (PLDR_DATA_TABLE_ENTRY_WIN8)LdrEntry;
		BOOL IsWin8 = RtlIsWindowsVersionInScope(6, 2, 0, 6, 3, -1);
		NtQuerySystemTime(&entry->LoadTime);
		entry->OriginalBase = headers->OptionalHeader.ImageBase;
		entry->BaseNameHashValue = LdrHashEntry(DllBaseName, false);
		entry->LoadReason = LoadReasonDynamicLoad;
		if (!(entry->DdagNode = (decltype(entry->DdagNode))
			RtlAllocateHeap(heap, HEAP_ZERO_MEMORY, IsWin8 ? sizeof(_LDR_DDAG_NODE_WIN8) : sizeof(_LDR_DDAG_NODE))))return FALSE;

		entry->NodeModuleLink.Flink = &entry->DdagNode->Modules;
		entry->NodeModuleLink.Blink = &entry->DdagNode->Modules;
		entry->DdagNode->Modules.Flink = &entry->NodeModuleLink;
		entry->DdagNode->Modules.Blink = &entry->NodeModuleLink;
		entry->DdagNode->State = LdrModulesReadyToRun;
		//
		// Pinned, as far as ntdll is concerned (LDR load count -1). Once the entry
		// is in LdrpHashTable, ntdll's own name lookups find it: GetModuleHandle
		// takes a transient reference and drops it through LdrpDereferenceModule,
		// LoadLibrary by name raises the load count and FreeLibrary lowers it. On
		// an unpinned entry that last drop runs ntdll's own teardown
		// (LdrpUnmapModule, LdrpDestroyNode) on a module ntdll never mapped. All
		// of LdrpIncrementModuleLoadCount, LdrpDecrementNodeLoadCountLockHeld and
		// LdrpDereferenceModule return early on -1, so pinned, ntdll never
		// counts, dereferences or tears down our entries; MemoryModulePP's own
		// reference count (dwReferenceCount) alone decides when it unloads.
		//
		entry->DdagNode->LoadCount = 0xFFFFFFFF;
		if (IsWin8) ((_LDR_DDAG_NODE_WIN8*)(entry->DdagNode))->ReferenceCount = 1;
		entry->ImageDll = entry->LoadNotificationsSent = entry->EntryProcessed =
			entry->InLegacyLists = true;
		entry->ProcessAttachCalled = false;

		//
		// Opt out of ntdll's per-thread DllMain notifications, the same thing
		// DisableThreadLibraryCalls() does for a normally loaded DLL.
		//
		// We are linked into InInitializationOrderModuleList, so without this
		// ntdll calls this module's entry point with DLL_THREAD_ATTACH every time
		// any thread starts, on threads and at times we do not control -- and
		// notably from the loader worker threads that ntdll spins up to service
		// ordinary LoadLibrary calls. Because the image and this entry are freed
		// by us rather than by the OS loader, such a notification can land on a
		// module that is being torn down, and ntdll then calls an entry point in
		// released memory. Under page heap that reproduced as execution at an
		// address with no owning module, dispatched from inside ntdll's thread
		// initialization path.
		//
		entry->DontCallForThreads = true;
		entry->InExceptionTable = !(dwFlags & LOAD_FLAGS_NOT_ADD_INVERTED_FUNCTION);
		entry->CorImage = CorImage;
		entry->CorILOnly = CorIL;

		//
		// Publish last. Everything above is private to this thread -- the entry
		// is not in any of ntdll's structures yet -- so the tree receives a node
		// that is already complete: DllBase set (it is the key), SizeOfImage,
		// both names, and a live DdagNode, which ntdll dereferences when it
		// walks. Inserting first and filling in afterwards left a window in
		// which ntdll could read a node keyed on zero.
		//
		// The lock covers the search as well as the insert, not just the write:
		// the walk that finds the insertion point reads nodes ntdll may be
		// rebalancing. That is why it is taken here rather than inside
		// RtlInsertModuleBaseAddressIndexNode.
		//
		// Nothing between here and the return can fail, so there is no
		// half-published state to unwind.
		//
		BOOLEAN indexed = FALSE;
		{
			MmpDatatableLockGuard databaseLock;
			if (!NT_SUCCESS(RtlInsertModuleBaseAddressIndexNode(LdrEntry, BaseAddress, &indexed))) {
				//
				// The caller frees the entry but not this, so it has to go here.
				//
				RtlFreeHeap(heap, 0, entry->DdagNode);
				entry->DdagNode = nullptr;
				return FALSE;
			}
		}

		//
		// Only what actually went into the tree, never an unconditional true:
		// this bit is what teardown reads to decide whether to hand ntdll a node
		// to remove.
		//
		entry->InIndexes = indexed;

		FlagsProcessed = true;
	}

	case WINDOWS_VERSION::win7: {
		if (MmpGlobalDataPtr->LdrDataTableEntrySize == sizeof(LDR_DATA_TABLE_ENTRY_WIN7)) {
			auto entry = (PLDR_DATA_TABLE_ENTRY_WIN7)LdrEntry;
			entry->OriginalBase = headers->OptionalHeader.ImageBase;
			NtQuerySystemTime(&entry->LoadTime);
		}
	}
	case WINDOWS_VERSION::vista: {
		if (MmpGlobalDataPtr->LdrDataTableEntrySize == sizeof(LDR_DATA_TABLE_ENTRY_VISTA) ||
			MmpGlobalDataPtr->LdrDataTableEntrySize == sizeof(LDR_DATA_TABLE_ENTRY_WIN7)) {
			auto entry = (PLDR_DATA_TABLE_ENTRY_VISTA)LdrEntry;
			InitializeListHead(&entry->ForwarderLinks);
			InitializeListHead(&entry->StaticLinks);
			InitializeListHead(&entry->ServiceTagLinks);
		}
	}
	case WINDOWS_VERSION::xp: {
		// Identity is set at the top of the function now; see the note there.
		if (!FlagsProcessed) {
			LdrEntry->Flags = LDRP_IMAGE_DLL | LDRP_ENTRY_INSERTED | LDRP_ENTRY_PROCESSED;

			if (CorImage)LdrEntry->Flags |= LDRP_COR_IMAGE;
		}
		InitializeListHead(&LdrEntry->HashLinks);
		return TRUE;
	}
	default:return FALSE;
	}
}

BOOL NTAPI RtlFreeLdrDataTableEntry(_In_ PLDR_DATA_TABLE_ENTRY LdrEntry) {
	HANDLE heap = NtCurrentPeb()->ProcessHeap;
	switch (MmpGlobalDataPtr->WindowsVersion) {
	case WINDOWS_VERSION::win11:
	case WINDOWS_VERSION::win10:
	case WINDOWS_VERSION::win10_1:
	case WINDOWS_VERSION::win10_2:
	case WINDOWS_VERSION::win8:
	case WINDOWS_VERSION::winBlue: {
		auto entry = (PLDR_DATA_TABLE_ENTRY_WIN10)LdrEntry;

		//
		// Make the entry unreachable before dismantling anything it points at.
		//
		// This used to free the DdagNode first and unlink the entry afterwards,
		// in the fall-through below. That left a window in which the entry was
		// still linked into all three of ntdll's module lists while its DdagNode
		// pointer was already dangling, and ntdll's loader walks those lists and
		// dereferences DdagNode. Once the freed block was reused, ntdll followed
		// whatever now lived there, which is how it ended up raising
		// FAST_FAIL_CORRUPT_LIST_ENTRY from inside LdrpInsertDataTableEntry on an
		// unrelated thread doing an ordinary LoadLibrary.
		//
		// Unlink first, then take the entry out of the base address index, and
		// only then release what it owns. The links are reset to self-referential
		// so that the RemoveEntryList calls in the fall-through case below are
		// harmless no-ops rather than a second unlink that would corrupt the
		// neighbours we already spliced out.
		//
		// All of that runs under ntdll!LdrpModuleDatatableLock, which is the lock
		// that guards these structures -- the loader lock does not. One section
		// covers the unlink and the de-index because they are one logical
		// operation, making the entry unreachable, and because that lock is an
		// SRW lock and cannot be taken twice on one thread.
		//
		// RtlFreeDependencies is deliberately outside it: it calls LdrUnloadDll,
		// which takes the same lock, so holding it there would self-deadlock. It
		// is a no-op for our entries in any case, since we never populate
		// DdagNode->Dependencies.
		//
		{
			MmpDatatableLockGuard databaseLock;

			RemoveEntryList(&LdrEntry->InLoadOrderLinks);
			MmpTestHold();
			RemoveEntryList(&LdrEntry->InMemoryOrderLinks);
			RemoveEntryList(&LdrEntry->InInitializationOrderLinks);
			RemoveEntryList(&LdrEntry->HashLinks);
			InitializeListHead(&LdrEntry->InLoadOrderLinks);
			InitializeListHead(&LdrEntry->InMemoryOrderLinks);
			InitializeListHead(&LdrEntry->InInitializationOrderLinks);
			InitializeListHead(&LdrEntry->HashLinks);

			//
			// Only if the node is actually in the tree. Removing one that never
			// went in means handing ntdll's RtlRbRemoveNode an all-zero node,
			// whose null ParentValue reads as "I am the root" -- which unlinks
			// the real root and corrupts the index.
			//
			if (entry->InIndexes) RtlRemoveModuleBaseAddressIndexNode(LdrEntry);
		}

		RtlFreeDependencies(entry);

		//
		// The entry is unreachable now, but not yet unreferenced: an ntdll lookup
		// that found it in LdrpHashTable before the unlink above has released
		// the lock and will still call LdrpDereferenceModule on it, which reads
		// DdagNode->LoadCount. Freeing DdagNode (or the entry) here is what
		// crashed ntdll at LdrpDereferenceModule+0x10 under the stress harness's
		// name-lookup threads. ntdll keeps no count of such in-flight lookups
		// that we could wait on, so the entry, its DdagNode and its names are
		// left allocated, still marked pinned, and a late dereference is a
		// harmless no-op. That leaks a few hundred bytes per unloaded memory
		// module; the image itself is still released by the caller.
		//
		entry->DdagNode->State = LdrModulesUnloaded;
		return TRUE;
	}
	case WINDOWS_VERSION::win7:
	case WINDOWS_VERSION::vista: {
		if (MmpGlobalDataPtr->LdrDataTableEntrySize == sizeof(LDR_DATA_TABLE_ENTRY_VISTA) ||
			MmpGlobalDataPtr->LdrDataTableEntrySize == sizeof(LDR_DATA_TABLE_ENTRY_WIN7)) {
			PLDR_DATA_TABLE_ENTRY_VISTA entry = (decltype(entry))LdrEntry;
			PLIST_ENTRY head = &entry->ForwarderLinks, next = head->Flink;
			while (head != next) {
				PLDR_DATA_TABLE_ENTRY dep = *(decltype(&dep))((size_t*)next + 2);
				LdrUnloadDll(dep->DllBase);
				next = next->Flink;
				RtlFreeHeap(heap, 0, next->Blink);
			}
		}
	}
	case WINDOWS_VERSION::xp: {
		RtlFreeHeap(heap, 0, LdrEntry->BaseDllName.Buffer);
		RtlFreeHeap(heap, 0, LdrEntry->FullDllName.Buffer);
		RemoveEntryList(&LdrEntry->InLoadOrderLinks);
		RemoveEntryList(&LdrEntry->InMemoryOrderLinks);
		RemoveEntryList(&LdrEntry->InInitializationOrderLinks);

		//
		// No HashLinks unlink here: on the versions that reach this through the
		// fall-through above it was already unlinked under the datatable lock and
		// reset to self-referential.
		//
		RtlFreeHeap(heap, 0, LdrEntry);
		return TRUE;
	}
	default:return FALSE;
	}
}

NTSTATUS NTAPI RtlUpdateReferenceCount(
	_Inout_ PMEMORYMODULE pModule,
	_In_ DWORD Flags) {
	if (Flags != FLAG_REFERENCE && Flags != FLAG_DEREFERENCE)return STATUS_INVALID_PARAMETER_2;

	if (pModule->dwReferenceCount == 0xffffffff)return STATUS_SUCCESS;

	if (PLDR_DATA_TABLE_ENTRY(pModule->LdrEntry)->ObsoleteLoadCount == 0xffff) {
		pModule->dwReferenceCount = 0xffffffff;
		return STATUS_SUCCESS;
	}

	if (Flags == FLAG_REFERENCE) {
		++pModule->dwReferenceCount;
	}
	else {
		if (pModule->dwReferenceCount)--pModule->dwReferenceCount;
	}

	return STATUS_SUCCESS;
}

NTSTATUS NTAPI RtlGetReferenceCount(
	_In_ PMEMORYMODULE pModule,
	_Out_ PULONG Count) {

	*Count = pModule->dwReferenceCount;

	return STATUS_SUCCESS;
}

//
// Test hook for the stress harness's forced-contention mode: when non-zero, the
// datatable-lock sections below spin this many microseconds between splices,
// so that ntdll's own loader is certain to contend with them. Zero in normal
// use, which costs one load of a global.
//
extern "C" __declspec(dllexport) volatile LONG MmpTestHoldUs = 0;

static void MmpTestHold() {
	LONG us = MmpTestHoldUs;
	if (us <= 0) return;
	LARGE_INTEGER freq, start, now;
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&start);
	do {
		YieldProcessor();
		QueryPerformanceCounter(&now);
	} while ((now.QuadPart - start.QuadPart) * 1000000 / freq.QuadPart < us);
}

VOID NTAPI RtlInsertMemoryTableEntry(_In_ PLDR_DATA_TABLE_ENTRY LdrEntry) {
	PPEB_LDR_DATA PebData = NtCurrentPeb()->Ldr;

	//
	// The links are self-initialised, so that unlinking an entry that never made
	// it into a bucket (no LdrpHashTable located) is a harmless no-op.
	//
	LdrEntry->HashLinks.Flink = &LdrEntry->HashLinks;
	LdrEntry->HashLinks.Blink = &LdrEntry->HashLinks;

	PLIST_ENTRY LdrpHashTable = MmpGlobalDataPtr->MmpLdrEntry->LdrpHashTable;

	//
	// The three module lists and LdrpHashTable are all guarded by
	// ntdll!LdrpModuleDatatableLock, not by the loader lock: ntdll's own
	// LdrpInsertDataTableEntry splices the bucket and the two order lists inside
	// one exclusive hold of it. Splicing under the loader lock alone is what
	// produced FAST_FAIL_CORRUPT_LIST_ENTRY inside LdrpInsertDataTableEntry --
	// two concurrent tail inserts lose one update and leave
	// head->Blink->Flink != head. The hash insert was once dropped for that
	// failure, before the wrong lock was found to be the cause; it is back, under
	// the right lock, so that GetModuleHandle and LoadLibrary by name find the
	// module.
	//
	// The section is deliberately just the splices. The lock is an SRW lock and
	// therefore not recursive, so nothing that can re-enter the loader may run
	// inside it.
	//
	MmpDatatableLockGuard databaseLock;

	InsertTailList(&PebData->InLoadOrderModuleList, &LdrEntry->InLoadOrderLinks);
	MmpTestHold();
	InsertTailList(&PebData->InMemoryOrderModuleList, &LdrEntry->InMemoryOrderLinks);
	InsertTailList(&PebData->InInitializationOrderModuleList, &LdrEntry->InInitializationOrderLinks);
	if (LdrpHashTable) {
		InsertTailList(&LdrpHashTable[LdrHashEntry(LdrEntry->BaseDllName)], &LdrEntry->HashLinks);
	}
}

PLDR_DATA_TABLE_ENTRY NTAPI RtlFindLdrTableEntryByHandle(_In_ PVOID BaseAddress) {
	PLIST_ENTRY ListHead = &NtCurrentPeb()->Ldr->InLoadOrderModuleList, ListEntry = ListHead->Flink;
	PLDR_DATA_TABLE_ENTRY CurEntry;
	while (ListEntry != ListHead) {
		CurEntry = CONTAINING_RECORD(ListEntry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
		ListEntry = ListEntry->Flink;
		if (CurEntry->DllBase == BaseAddress) {
			return CurEntry;
		}
	}
	return nullptr;
}

PLDR_DATA_TABLE_ENTRY NTAPI RtlFindLdrTableEntryByBaseName(_In_z_ PCWSTR BaseName) {
	PLIST_ENTRY ListHead = &NtCurrentPeb()->Ldr->InLoadOrderModuleList, ListEntry = ListHead->Flink;
	PLDR_DATA_TABLE_ENTRY CurEntry;
	while (ListEntry != ListHead) {
		CurEntry = CONTAINING_RECORD(ListEntry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
		ListEntry = ListEntry->Flink;
		if (!_wcsnicmp(BaseName, CurEntry->BaseDllName.Buffer, (CurEntry->BaseDllName.Length / sizeof(wchar_t)) - 4) ||
			!_wcsnicmp(BaseName, CurEntry->BaseDllName.Buffer, CurEntry->BaseDllName.Length / sizeof(wchar_t))) {
			return CurEntry;
		}
	}
	return nullptr;
}

ULONG NTAPI LdrHashEntry(_In_ UNICODE_STRING& DllBaseName, _In_ BOOL ToIndex) {
	ULONG result = 0;

	switch (MmpGlobalDataPtr->WindowsVersion) {
	case WINDOWS_VERSION::xp:
		result = RtlUpcaseUnicodeChar(DllBaseName.Buffer[0]) - 'A';
		break;

	case WINDOWS_VERSION::vista:
		result = RtlUpcaseUnicodeChar(DllBaseName.Buffer[0]) - 1;
		break;

	case WINDOWS_VERSION::win7:
		for (USHORT i = 0; i < (DllBaseName.Length / sizeof(wchar_t)); ++i)
			result += 0x1003F * RtlUpcaseUnicodeChar(DllBaseName.Buffer[i]);
		break;

	default:
		RtlHashUnicodeString(&DllBaseName, TRUE, HASH_STRING_ALGORITHM_DEFAULT, &result);
		break;
	}

	if (ToIndex)result &= (LDR_HASH_TABLE_ENTRIES - 1);
	return result;
}
