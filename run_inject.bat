@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0"
if /i "%~1"=="help" goto :help
if /i "%~1"=="--help" goto :help
if /i "%~1"=="friend-arm" goto :run
powershell -NoProfile -ExecutionPolicy Bypass -File tools\ensure_native_build.ps1 -OutputDirectory build
if errorlevel 1 goto :failed
:run
python tools\launch.py %*
set "EBON_EXIT=%ERRORLEVEL%"
popd
exit /b %EBON_EXIT%
:help
echo 用法: run_inject.bat [sdk^|aes^|gameplay^|friend^|friend-arm^|character] [额外参数]
echo 默认 SDK: F5/F6 生成 SDK，F9 扫描 AES，F10 采集资源。
echo friend-arm 接受 --capture；character 接受 --character / --source / --capture。
echo 其余模式参数透传给 ebon_cli.py inject-and-dump。
popd
exit /b 0
:failed
popd
exit /b 1
