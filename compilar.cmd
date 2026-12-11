@echo off
rem ===========================================================================
rem  AntiSynaptics - compila o executavel unico em dist\
rem  Usa o compilador C# que ja vem no Windows (.NET Framework 4.x): nao precisa
rem  de Visual Studio, SDK ou internet.
rem ===========================================================================
setlocal
cd /d "%~dp0"

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo ERRO: compilador C# do .NET Framework 4.x nao encontrado.
    exit /b 1
)

if exist dist rmdir /s /q dist
mkdir dist

echo Compilando AntiSynaptics.exe ...
"%CSC%" /nologo /optimize+ /warn:4 /target:exe /platform:anycpu ^
  /win32manifest:src\AntiSynaptics\app.manifest ^
  /win32icon:assets\AntiSynaptics.ico ^
  /out:dist\AntiSynaptics.exe ^
  /r:System.Management.dll /r:Microsoft.CSharp.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.ServiceProcess.dll ^
  /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll ^
  /recurse:src\AntiSynaptics\*.cs
if errorlevel 1 (
    echo ERRO na compilacao.
    exit /b 1
)

copy /y docs\LEIA-ME.txt dist\ >nul
copy /y docs\Documentacao-Virus.html dist\ >nul

powershell -NoProfile -Command ^
  "$h = (Get-FileHash dist\AntiSynaptics.exe -Algorithm SHA256).Hash;" ^
  "Set-Content dist\SHA256.txt ('AntiSynaptics.exe  SHA-256: ' + $h) -Encoding ASCII;" ^
  "Write-Host ('SHA-256: ' + $h)"

echo.
echo Pronto: dist\AntiSynaptics.exe
echo Copie a pasta dist\ para um pendrive com trava de gravacao.
exit /b 0
