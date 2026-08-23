@echo off
rem
rem Build every shipping configuration of MemoryModulePP.
rem
rem The solution's Debug/Release configurations map to the project's DebugDll and
rem ReleaseDll, which are the ones with an OutDir pointing at nativelibs:
rem
rem     Release -> ..\nativelibs\lib-bin        (what the launcher loads)
rem     Debug   -> ..\nativelibs\lib-bin-debug
rem
rem That mapping is easy to miss, and it is why stress\build.cmd overrides OutDir
rem to stress\bin instead: a test build must never quietly replace the shipping
rem binaries. Use this when you *do* mean to replace them, and stress\build.cmd
rem when you are iterating.
rem
setlocal

set SLN=%~dp0MemoryModulePP.sln

if not "%VSCMD_ARG_HOST_ARCH%"=="" goto :haveenv
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo error: vswhere.exe not found; run this from a Developer Command Prompt.
    exit /b 1
)
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -property installationPath`) do set "VSPATH=%%i"
:haveenv

rem
rem Each target needs its own toolchain environment, so each is a separate cmd.
rem
for %%C in (Release Debug) do (
    call :one %%C ARM64 vcvarsarm64.bat || exit /b 1
    call :one %%C x64   vcvars64.bat    || exit /b 1
)

echo.
echo all configurations built
dir /b "%~dp0..\nativelibs\lib-bin\MemoryModule*.dll" "%~dp0..\nativelibs\lib-bin-debug\MemoryModule*.dll" 2>nul
exit /b 0

:one
echo === %1 ^| %2 ===
if "%VSPATH%"=="" (
    msbuild "%SLN%" /t:Rebuild /p:Configuration=%1 /p:Platform=%2 /v:minimal /nologo
) else (
    cmd /c ""%VSPATH%\VC\Auxiliary\Build\%3" >nul && msbuild "%SLN%" /t:Rebuild /p:Configuration=%1 /p:Platform=%2 /v:minimal /nologo"
)
if errorlevel 1 (
    echo error: %1^|%2 failed.
    exit /b 1
)
exit /b 0
