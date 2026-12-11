# MemoryModulePP

MemoryModulePP, used to load a DLL from memory. MemoryModulePP is compatible with Win32 API and supports exception handling.

**MemoryModulePP is developed based on [MemoryModule][ref1].**

## Features
  - Compatible with Win32 API (GetModuleHandle, GetModuleFileName, GetProcAddress and any Resource API)
  - Support for C++ exceptions and SEH
    > In order to support 32-bit dll exception handling, the dll should enable the /SAFESEH linker option, 
    > otherwise the exception handler cannot pass the ```RtlIsValidHandler()``` check when an exception occurs
  - Support reference counting
  - Support Thread Local Storage<br/>
    *TLS is handled by ntdll's own `LdrpHandleTlsData` / `LdrpReleaseTlsEntry`, located at runtime (MmpLdrpTls.cpp, NtdllTls.cpp). The library's own reimplementation (`MMPP_USE_TLS=1`, MmpTls.cpp) has been removed.*
  - DllMain can receive four types of notifications
  - Several copies can live in one process<br/>
    *Copies of the library find each other through a named section and share state, statically linked or not. Build with ```MMPP_NAMESPACE=Name``` (```/p:MmppNamespace=Name``` for the project, which defaults to ```Dikta```) to keep a copy private to builds with the same name; see MmpNamespace.h. ```stress\twocopy.cpp``` runs two copies side by side.*
  - Support forward export
  - Support ```SetUnhandledExceptionFilter()```

## Tech

MemoryModulePP uses many open source projects and references to work properly:

* [Vergilius Project][ref0] - Some windows kernel structure reference.
* [MemoryModule][ref1] - Load dll from memory, reference and improve part of this repository's code.
* [Blackbone][ref2] - Windows memory hacking library, Referenced the idea of exception handling.
* [Exceptions on Windows x64][ref3] - How Windows x64 Exception Handling Works. (Russian)
* [Reactos][ref4] - How Windows loads dll.

## Todos
 - Add support for ReflectionLoader
 - Bug fixes

[ref0]: <https://www.vergiliusproject.com>
[ref1]: <https://github.com/fancycode/MemoryModule.git>
[ref2]: <https://github.com/DarthTon/Blackbone.git>
[ref3]: <https://habr.com/en/company/aladdinrd/blog/321868/>
[ref4]: <https://doxygen.reactos.org/>
[ref5]: <https://github.com/processhacker/processhacker.git>
