@echo off
rem ===========================================================================
rem  Triagem de seguranca - SOMENTE LEITURA (nao altera nem apaga nada).
rem  Pede permissao de administrador e roda o Triagem-Seguranca.ps1.
rem  Relatorio: C:\Triagem_<PC>_<data>.txt  (+ pasta e .zip com os detalhes)
rem ===========================================================================
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
echo.
echo  Triagem de seguranca - SOMENTE LEITURA
echo.
echo  Se voce suspeita de algum processo, digite o nome para investigacao detalhada
echo  (ex.: Windows.exe). Varios: separe por virgula. ENTER para pular.
echo.
set "ALVO="
set /p "ALVO=  Processo(s) para investigar: "
echo.
if defined ALVO (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& '%~dp0Triagem-Seguranca.ps1' -Investigar ('%ALVO%' -split ',')"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Triagem-Seguranca.ps1"
)
echo.
pause
