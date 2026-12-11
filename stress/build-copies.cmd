@echo off
rem
rem Builds N copies of the MemoryModule DLL, each under its own MMPP_NAMESPACE,
rem plus manycopy.exe, which runs them all in one process. See manycopy.cpp.
rem
rem     build-copies.cmd [x64^|arm64] [count]      (defaults: x64, 10)
rem
rem Copy 01 is built with no namespace at all -- the stock library, which is what
rem a third party's copy looks like. The rest are Copy02, Copy03, ...
rem Output: stress\bin[-arm64]\copies\NN\. Kept out of build.cmd because it is
rem N more builds of the library.
rem
setlocal enabledelayedexpansion

set ARCH=%~1
if "%ARCH%"=="" set ARCH=x64
set COUNT=%~2
if "%COUNT%"=="" set COUNT=10

if /i "%ARCH%"=="x64" (
    set TGT_ARCH=x64
    set MSBUILD_PLATFORM=x64
    set VCVARS=vcvars64.bat
    set BINSUFFIX=
) else (
    if /i "%ARCH%"=="arm64" (
        set TGT_ARCH=arm64
        set MSBUILD_PLATFORM=ARM64
        set VCVARS=vcvarsarm64.bat
        set BINSUFFIX=-arm64
    ) else (
        echo error: unknown architecture "%ARCH%"^; use x64 or arm64.
        exit /b 1
    )
)

set ROOT=%~dp0..
set OUT=%~dp0bin%BINSUFFIX%

if not "%VSCMD_ARG_TGT_ARCH%"=="%TGT_ARCH%" (
    set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
    if not exist "!VSWHERE!" (
        echo error: vswhere.exe not found; run this from a Developer Command Prompt.
        exit /b 1
    )
    for /f "usebackq tokens=*" %%i in (`"!VSWHERE!" -latest -property installationPath`) do set "VSPATH=%%i"
    call "!VSPATH!\VC\Auxiliary\Build\!VCVARS!" >nul
)

if not exist "%OUT%" mkdir "%OUT%"

for /l %%N in (1,1,%COUNT%) do (
    set NN=0%%N
    set NN=!NN:~-2!
    if %%N==1 (set NS=None) else (set NS=Copy!NN!)
    echo === copy !NN!: namespace !NS! ===
    rem OutDir/IntDir unquoted on purpose; see build.cmd.
    msbuild "%ROOT%\MemoryModule\MemoryModule.vcxproj" /t:Build ^
        /p:Configuration=ReleaseDll /p:Platform=%MSBUILD_PLATFORM% ^
        /p:SolutionDir=%ROOT%\ ^
        /p:OutDir=%OUT%\copies\!NN!\ ^
        /p:IntDir=%OUT%\copies\!NN!\obj\ ^
        /p:MmppNamespace=!NS! ^
        /v:quiet /nologo
    if errorlevel 1 (
        echo error: copy !NN! failed.
        exit /b 1
    )
)

echo === building manycopy ===
cl /nologo /std:c++17 /O2 /MT /EHsc ^
    /Fo"%OUT%\manycopy.obj" /Fd"%OUT%\manycopy.pdb" ^
    "%~dp0manycopy.cpp" ^
    /link /OUT:"%OUT%\manycopy.exe"
if errorlevel 1 (
    echo error: manycopy build failed.
    exit /b 1
)

echo.
echo built %COUNT% copies into %OUT%\copies
endlocal
