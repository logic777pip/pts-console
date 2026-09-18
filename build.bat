@echo off
rem ============================================================
rem  PTS Console build script (MinGW + Ninja + Qt6)
rem
rem  Usage:
rem     build.bat [build_dir] [qt_dir] [Release|Debug]
rem
rem  Default build type is Release. Pass Debug for a symbols-and-
rem  asserts build; note that Qt's official MinGW packages ship
rem  release libraries only, so a Debug build links against release
rem  Qt DLLs. That is fine on MinGW (same libstdc++/libgcc runtime),
rem  but it means the Debug package still ships release Qt DLLs.
rem
rem  Keep this file ASCII-only. cmd.exe reads .bat in the OEM code
rem  page (GBK on this machine), so UTF-8 Chinese comments get
rem  mis-decoded and can corrupt command parsing.
rem
rem  Why MinGW instead of MSVC:
rem  The Visual Studio install here has no Windows SDK, so rc.exe
rem  and mt.exe are missing and linking fails. Installing the SDK
rem  requires the VS Installer with elevation. MinGW needs none
rem  of that, and aqt ships a matching toolchain (tools_mingw1310)
rem  for the win64_mingw Qt build.
rem
rem  Important: use the MinGW below, NOT any other g++ on the
rem  machine. Qt's win64_mingw package is built with MinGW 13.1,
rem  and mixing MinGW versions breaks at link time (undefined
rem  references) because the ABI is not guaranteed compatible.
rem ============================================================

setlocal

set "MINGW=D:\qt-deps\Tools\mingw1310_64\bin"
rem Python venv lives on D: -- E:\apt_tool was full, and the venv is the
rem only part of this toolchain that was living on the crowded drive.
set "PYVENV=D:\pts-venv\Scripts"

set "BUILD_DIR=%~1"
if "%BUILD_DIR%"=="" set "BUILD_DIR=D:\pts-build"

set "QT_DIR=%~2"
if "%QT_DIR%"=="" set "QT_DIR=D:\qt-deps\6.8.3\mingw_64"

set "BUILD_TYPE=%~3"
if "%BUILD_TYPE%"=="" set "BUILD_TYPE=Release"

rem cmd has no clean enum validation; chained ifs are the idiomatic way.
if /i not "%BUILD_TYPE%"=="Release" if /i not "%BUILD_TYPE%"=="Debug" (
    echo [ERROR] build type must be Release or Debug, got: %BUILD_TYPE%
    exit /b 1
)

rem %~dp0 ends with a backslash. Strip it, otherwise the closing quote
rem gets escaped and cmake receives the whole command line as one path.
set "SRC_DIR=%~dp0"
if "%SRC_DIR:~-1%"=="\" set "SRC_DIR=%SRC_DIR:~0,-1%"

rem ---- Preflight ----
if not exist "%MINGW%\g++.exe" (
    echo [ERROR] MinGW g++ not found: %MINGW%\g++.exe
    exit /b 1
)
if not exist "%QT_DIR%\lib\cmake\Qt6\Qt6Config.cmake" (
    echo [ERROR] Qt6Config.cmake not found under %QT_DIR%
    exit /b 1
)
if not exist "%PYVENV%\cmake.exe" (
    echo [ERROR] cmake.exe not found: %PYVENV%\cmake.exe
    exit /b 1
)

rem MinGW first on PATH so the matching g++ wins over any other
set "PATH=%MINGW%;%PYVENV%;%PATH%"

for /f "tokens=*" %%v in ('g++ -dumpversion') do echo [1/3] MinGW g++ %%v

echo [2/3] Configuring
echo        source : %SRC_DIR%
echo        build  : %BUILD_DIR%
echo        Qt     : %QT_DIR%
echo        config : %BUILD_TYPE%
cmake -S "%SRC_DIR%" -B "%BUILD_DIR%" -G Ninja -DCMAKE_BUILD_TYPE=%BUILD_TYPE% -DCMAKE_PREFIX_PATH="%QT_DIR%" -DCMAKE_CXX_COMPILER="%MINGW%/g++.exe"
if errorlevel 1 (
    echo [ERROR] CMake configure failed
    exit /b 1
)

echo [3/3] Building...
cmake --build "%BUILD_DIR%"
if errorlevel 1 (
    echo [ERROR] Build failed
    exit /b 1
)

echo.
echo ============================================================
echo  Build finished
echo  Config: %BUILD_TYPE%
echo  Output: %BUILD_DIR%
echo ============================================================

endlocal
