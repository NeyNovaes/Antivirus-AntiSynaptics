@echo off
rem ===========================================================================
rem  AntiSynaptics - compila e executa os testes do motor.
rem  Com as amostras em amostras\ (veja amostras\README.md) roda a bateria
rem  completa; sem elas, so os testes com arquivos limpos do Windows.
rem ===========================================================================
setlocal
cd /d "%~dp0"

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"

if not exist build mkdir build
"%CSC%" /nologo /target:exe /out:build\Testes.exe ^
  /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:System.Core.dll ^
  /recurse:tests\AntiSynaptics.Tests\*.cs /recurse:src\AntiSynaptics\Motor\*.cs
if errorlevel 1 (
    echo ERRO na compilacao dos testes.
    exit /b 1
)

build\Testes.exe amostras
exit /b %errorlevel%
