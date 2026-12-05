@echo off
rem Diagnostico interno de arquivos suspeitos - SOMENTE LEITURA.
rem Relatorio: C:\Diagnostico_<PC>_<data>.txt
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Diagnostico-Arquivos.ps1"
echo.
pause
