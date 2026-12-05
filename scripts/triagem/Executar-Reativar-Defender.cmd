@echo off
rem Reativa o Windows Defender com exclusoes para as ferramentas automotivas.
rem Rode SOMENTE depois de limpar o PC com o AntiSynaptics.
rem Relatorio com instrucoes para desfazer: C:\Defender_<PC>_<data>.txt
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Reativar-Defender.ps1"
echo.
pause
