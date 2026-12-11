#pragma once

//
// Build-time namespace for this copy of the library.
//
// Every MemoryModulePP instance in a process finds the others through a named
// section, `MMPP*<hash>`, and whichever initializes second adopts the first
// one's global data -- its located ntdll internals, its import resolver list,
// and a table of function pointers into the first copy's code. That holds for
// static-library builds too: linking gives each copy its own code and its own
// MmpGlobalDataPtr variable, but the name is per process, so the second copy
// still collides with it at run time. The only guard is the version check, and
// a preview version has to match exactly, so two components that ship their own
// copy and update on different schedules stop working together the day one of
// them moves.
//
// Define MMPP_NAMESPACE to a bare identifier (cl -DMMPP_NAMESPACE=Jna, or
// /p:MmppNamespace=Jna for the project) and this copy becomes private:
//
//   - its section is `MMPP<namespace>*<hash>`, so it shares global data only
//     with copies built with the same namespace;
//   - the signature it stamps into the modules it maps is mixed with the
//     namespace, so it does not take another copy's module for its own, and
//     another copy does not take this one's. The MEMORYMODULE layout behind
//     that signature belongs to whichever copy wrote it.
//
// What stays process-wide regardless, because it is ntdll's and there is only
// one: the loader lists, LdrpHashTable and the base-address index (each copy
// takes ntdll's own lock around them), ntdll's TLS bookkeeping, and on emulated
// x64 the entry-thunk tags written beside LdrpHandleTlsData/LdrpReleaseTlsEntry.
//
// Left undefined, the name and the signature are exactly what they always were.
//
#define MMPP_STRINGIZE_(x) #x
#define MMPP_STRINGIZE(x) MMPP_STRINGIZE_(x)
#define MMPP_WIDEN_(x) L##x
#define MMPP_WIDEN(x) MMPP_WIDEN_(x)

#ifdef MMPP_NAMESPACE
#define MMPP_NAMESPACE_A MMPP_STRINGIZE(MMPP_NAMESPACE)
#else
#define MMPP_NAMESPACE_A ""
#endif
#define MMPP_NAMESPACE_W MMPP_WIDEN(MMPP_NAMESPACE_A)

#ifdef __cplusplus

//
// The namespace ends up inside an object-manager path and a fixed buffer, so it
// is held to letters, digits and underscore, and to 32 characters.
//
constexpr bool MmpIsValidNamespace(const char* s) {
	int n = 0;
	for (; *s; ++s, ++n) {
		char c = *s;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false;
	}
	return n <= 32;
}
static_assert(MmpIsValidNamespace(MMPP_NAMESPACE_A), "MMPP_NAMESPACE must be at most 32 characters of [A-Za-z0-9_]");

//
// FNV-1a of the namespace, forced nonzero; zero for the empty namespace so the
// unnamespaced signature is unchanged.
//
constexpr unsigned long long MmpNamespaceHash(const char* s) {
	if (!*s) return 0;
	unsigned long long h = 14695981039346656037ull;
	for (; *s; ++s) h = (h ^ (unsigned char)*s) * 1099511628211ull;
	return h ? h : 1;
}

#endif
