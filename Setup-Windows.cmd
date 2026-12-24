@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
title Zonely - Service Setup
echo.
echo   ZONELY   /   Windows service setup
echo.
if not exist "setup.json" (
 echo Missing setup.json. Extract the entire ZIP file before running setup.
 goto fail
)
where docker.exe >nul 2>&1
if not errorlevel 1 goto engine
echo Docker Desktop is required. On Windows Server, use a Linux virtual machine.
choice /C YN /M "Install Docker Desktop?"
if errorlevel 2 goto fail
where winget.exe >nul 2>&1
if errorlevel 1 (
 echo Docker Desktop: https://docs.docker.com/desktop/setup/install/windows-install/
 goto fail
)
winget.exe install --exact --id Docker.DockerDesktop --source winget
if errorlevel 1 goto fail
echo Open Docker Desktop and finish the initial setup. Restart if prompted,
echo then run this file again.
goto end
:engine
docker info --format "{{.OSType}}" 2>nul | findstr /x "linux" >nul
if errorlevel 1 (
 echo Start Docker Desktop and switch to Linux containers.
 goto fail
)
docker compose version || goto fail
if not exist "sftp.enabled" goto ready
if not defined SFTP_SHARE set /p "SFTP_SHARE=Full path to the shared sftp folder: "
if not defined SFTP_SHARE goto fail
powershell.exe -NoProfile -NonInteractive -Command "$path=[IO.Path]::GetFullPath($env:SFTP_SHARE); $parent=[IO.Directory]::GetParent($path); if ([IO.Path]::GetFileName($path) -ne 'sftp' -or !$parent.Exists) {exit 1}; if (![IO.Directory]::Exists($path)) {if ($parent.Name -notmatch '^(\.[a-zA-Z0-9_-]+|zonely-private)$' -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {exit 1}; [void][IO.Directory]::CreateDirectory($path)}" || goto fail
if not exist "connection" mkdir connection
:ready
echo [1/3] Preparing service settings...
docker run --rm -i --network none --env ZONELY_SITE --env ZONELY_WAF_ORIGIN --env SFTP_SHARE --mount "type=bind,source=%CD%,target=/setup" python:3.12-alpine python -B /setup/setup.py || goto fail
docker compose --env-file services.env config --quiet || goto fail
echo [2/3] Downloading and starting services...
docker compose --env-file services.env up -d --build --wait --wait-timeout 180 || goto fail
if not exist "sftp.enabled" goto summary
docker compose --env-file services.env run --rm --no-deps sftp-setup || goto fail
echo Enter api_key from connection\sftpgo.json in the SFTPGo settings.
:summary
echo [3/3] Services started.
docker compose --env-file services.env ps
if not exist sftp.enabled echo Enter the address and API key from panel.json in the admin panel.
echo Keep this folder and its keys private. Check DNS and HTTPS access.
if exist game.enabled (
  echo Starting the native game gateway. Keep it running while accepting connections.
  powershell.exe -NoProfile -NonInteractive -Command "$exe=(Resolve-Path -LiteralPath 'Zonely-Game-WAF.exe').Path; if (!(Get-Process -Name 'Zonely-Game-WAF' -ErrorAction SilentlyContinue | Where-Object Path -eq $exe)) {Start-Process -FilePath $exe -WindowStyle Hidden}" || goto fail
  echo Run Zonely-Game-WAF.exe again after restarting Windows.
)
:end
popd
pause
exit /b 0
:fail
echo Setup failed. Check the message above.
popd
pause
exit /b 1
