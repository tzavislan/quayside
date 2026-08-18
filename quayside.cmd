@echo off
REM ===========================================================================
REM  quayside launcher — double-click this file, or run it from a prompt.
REM
REM  A .cmd rather than a committed .exe on purpose. An executable in a source
REM  repository is a ~50 MB opaque blob that reviewers cannot read, antivirus
REM  heuristics dislike, and that goes stale the moment anything changes. This
REM  is three lines of readable text that always launches the current code.
REM
REM  To build a real single-folder executable, see tools\build_exe.py.
REM
REM  Arguments pass straight through:
REM      quayside.cmd --simulated
REM      quayside.cmd --list-scenarios
REM ===========================================================================
setlocal

cd /d "%~dp0"

where uv >nul 2>&1
if errorlevel 1 (
    echo.
    echo   uv is not installed, or is not on PATH.
    echo.
    echo   quayside runs from source through uv, which manages the Python
    echo   version and the virtual environment for you. Install it with:
    echo.
    echo       winget install --id=astral-sh.uv -e
    echo.
    echo   then run this file again.
    echo.
    pause
    exit /b 1
)

REM --frozen keeps the resolved lockfile authoritative, so launching never
REM silently upgrades a dependency underneath a tool that talks to production.
uv run --frozen quayside %*
set EXITCODE=%ERRORLEVEL%

if not "%EXITCODE%"=="0" (
    echo.
    echo   quayside exited with code %EXITCODE%.
    if "%1"=="" echo   Try: quayside.cmd --simulated
    echo.
    pause
)

endlocal & exit /b %EXITCODE%
