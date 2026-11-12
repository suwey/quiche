@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set RUST_LOG=DEBUG

echo Working directory: %cd%
echo RUST_LOG = %RUST_LOG%

:: Check if anywhere.exe exists
if not exist "anywhere.exe" (
    echo.
    echo ERROR: anywhere.exe not found in %cd%
    echo.
    pause
    exit /b 1
)

:: Check administrator privileges via reg query (fails without admin)
reg query "HKU\S-1-5-19" >nul 2>&1
if !errorlevel! equ 0 (
    echo Running as administrator.
    goto :run
)

echo.
echo Not running as administrator.
echo Use transparent proxy mode? (requires admin)
echo   [Y] Yes, restart as admin
echo   [N] No, continue without admin
set "choice=N"
set /p choice=Select (y/N): 

if /i "!choice!"=="Y" (
    echo Restarting as admin...
    powershell -NoProfile -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\" ^& pause' -Verb RunAs"
    exit /b
)
echo Continuing without admin privileges.

:run
echo.
echo Starting anywhere.exe... (output -^> anywhere.log)
echo.

:: Auto-restart on abnormal exits (fail-fast native aborts surface as huge
:: negative exit codes with no log output). A clean exit (0) or Ctrl+C is
:: not restarted; give up after 5 consecutive crashes so a systemic failure
:: does not turn into a busy loop.
set /a crashes=0
:runloop
echo [%date% %time%] anywhere.exe starting (crashes so far: !crashes!)...
anywhere.exe >> anywhere.log 2>&1
set ec=!errorlevel!
set reason=
if "!ec!"=="-1073740791" set "reason= [0xC0000409 fail-fast abort]"
if "!ec!"=="-1073741819" set "reason= [0xC0000005 access violation]"
if "!ec!"=="-1073741510" set "reason= [Ctrl+C]"
echo [%date% %time%] anywhere.exe exited with code !ec!!reason!
if "!ec!"=="0" goto :done
if "!ec!"=="-1073741510" goto :done
set /a crashes+=1
if !crashes! geq 5 (
    echo 5 consecutive abnormal exits, not restarting again.
    goto :done
)
echo -------------------------------------------------------------------------------
echo  AUTO-RESTART: anywhere.exe crashed!reason!  (attempt !crashes!/5)
echo  New instance launching now - it stays up until it exits again.
echo -------------------------------------------------------------------------------
timeout /t 2 /nobreak >nul
goto :runloop

:done
echo.
echo Press any key to close...
pause >nul
