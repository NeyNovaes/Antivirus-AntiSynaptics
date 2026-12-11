@echo off
:: Pede permissao de Administrador
net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs" & exit /b)
cd /d "%~dp0"
echo ============================================================
echo  AntiSynaptics
echo   1 = So verificar (nao altera nada)
echo   2 = Verificar e LIMPAR
echo ============================================================
set /p OP=Escolha 1 ou 2:
if "%OP%"=="2" (python -I "%~dp0antisynaptics.py" --limpar %*) else (python -I "%~dp0antisynaptics.py" %*)
echo.
pause
