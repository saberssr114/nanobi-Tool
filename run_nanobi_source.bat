@echo off
rem Launch nanobi from source. This avoids the unsigned EXE that SmartScreen/Defender may block.
cd /d "%~dp0"
where pythonw >nul 2>nul
if %ERRORLEVEL%==0 (
  start "" pythonw.exe "nanobi.py"
) else (
  where py >nul 2>nul
  if %ERRORLEVEL%==0 (
    start "" py -3w "nanobi.py"
  ) else (
    echo Python was not found on PATH. Install Python 3 or run the packaged EXE.
    pause
  )
)
