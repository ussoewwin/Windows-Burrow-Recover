@echo off
setlocal
rem Strip this machine's directory layout out of the binary so the published
rem release never carries a local path or user name.
set "RUSTFLAGS=--remap-path-prefix=%CD%=/build --remap-path-prefix=%USERPROFILE%\.cargo=/cargo --remap-path-prefix=%USERPROFILE%=/home"
cargo build --release
if %errorlevel% neq 0 exit /b %errorlevel%
copy /y target\release\BurrowRecover.exe BurrowRecover.exe >nul
echo Built BurrowRecover.exe successfully.
