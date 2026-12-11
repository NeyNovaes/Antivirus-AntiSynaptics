@echo off
rem ===========================================================================
rem  Investigacao de fraude bancaria / roubo de dados - SOMENTE LEITURA
rem  (nao altera, nao finaliza e nao apaga nada).
rem  Pede permissao de administrador e roda o Investigar-Fraude-Bancaria.ps1.
rem  Relatorio: C:\Fraude_<PC>_<data>\relatorio.txt  (+ .zip com tudo)
rem ===========================================================================
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
echo.
echo  Investigacao de fraude bancaria - SOMENTE LEITURA
echo  Deixe o PC DESCONECTADO da internet durante a analise.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Investigar-Fraude-Bancaria.ps1"
echo.
pause
