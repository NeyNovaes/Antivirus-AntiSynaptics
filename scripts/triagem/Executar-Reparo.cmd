@echo off
rem Reparo do Windows (SFC, DISM, busca e menu Iniciar). Rode DEPOIS da limpeza com o AntiSynaptics.
rem Log: C:\Reparo_<PC>_<data>.txt
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Reparar-Windows.ps1"
echo.
pause
