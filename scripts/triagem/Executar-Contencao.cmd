@echo off
rem Contencao do Neshta e do njRAT (Windows.exe). Move para a quarentena, nao apaga.
rem Relatorio com instrucoes para desfazer: C:\Contencao_<PC>_<data>.txt
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Conter-Ameacas.ps1"
echo.
pause
