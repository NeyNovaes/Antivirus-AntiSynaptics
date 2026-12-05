@echo off
rem Move para a quarentena os updaters SEM ASSINATURA do Google e do Telegram
rem (somente se o hash for exatamente o do relatorio da triagem).
rem Relatorio com instrucoes para desfazer: C:\Remocao_<PC>_<data>.txt
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Remover-Updaters.ps1"
echo.
pause
