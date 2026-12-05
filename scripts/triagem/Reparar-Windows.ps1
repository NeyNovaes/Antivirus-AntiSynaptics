<#
.SYNOPSIS
    Reparo do Windows depois da limpeza: arquivos do sistema (SFC/DISM) e busca/menu Iniciar.

.DESCRIPTION
    Rode SOMENTE depois de limpar os virus com o AntiSynaptics e reiniciar.
      1. SFC /scannow            - corrige arquivos do sistema usando a copia local do Windows.
      2. DISM /RestoreHealth     - corrige a copia local do Windows. Precisa de internet
                                   (Windows Update) OU de uma ISO/pendrive do Windows da mesma
                                   versao (parametro -FonteWindows, ex.: D:\sources\install.wim).
      3. SFC /scannow de novo    - se o DISM corrigiu algo.
      4. Busca e menu Iniciar    - mostra politicas que desativam a busca, reativa o servico
                                   Windows Search e re-registra os componentes do menu Iniciar
                                   e da busca para todos os usuarios.
    Log completo: C:\Reparo_<PC>_<data>.txt
#>
param([string]$FonteWindows)

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) { Write-Host 'Execute como administrador (use o Executar-Reparo.cmd).' -ForegroundColor Red; exit 1 }
$log = Join-Path "$env:SystemDrive\" ("Reparo_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
Start-Transcript -Path $log | Out-Null
function Etapa([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }

Write-Host "Windows: $((Get-CimInstance Win32_OperatingSystem).Caption) build $((Get-CimInstance Win32_OperatingSystem).BuildNumber)"

# Reinicio pendente: o SFC/DISM nao rodam ate o Windows concluir a operacao pendente
$pendente = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pendente) {
    Write-Host ''
    Write-Host 'HA UM REINICIO PENDENTE do Windows. O SFC e o DISM nao funcionam ate ele ser concluido.' -ForegroundColor Yellow
    Write-Host 'REINICIE o computador e rode este reparo de novo.' -ForegroundColor Yellow
    Stop-Transcript | Out-Null
    Write-Host "Log: $log" -ForegroundColor Green
    exit 2
}

# Servicos necessarios ao DISM (as vezes desativados junto com o Defender/atualizacoes)
foreach ($s in 'wuauserv', 'BITS', 'TrustedInstaller', 'cryptsvc') {
    $sv = Get-CimInstance Win32_Service -Filter "Name='$s'" -ErrorAction SilentlyContinue
    if ($sv -and $sv.StartMode -eq 'Disabled') {
        Set-Service -Name $s -StartupType Manual
        Write-Host "Servico $s estava DESATIVADO: reativado (inicio manual) para o DISM funcionar." -ForegroundColor Yellow
    }
}

Etapa '1/4 SFC (verificacao dos arquivos do sistema)'
& "$env:windir\System32\sfc.exe" /scannow
$sfc1 = $LASTEXITCODE

Etapa '2/4 DISM (reparo da copia local do Windows)'
$online = Test-Connection -ComputerName 'www.microsoft.com' -Count 1 -Quiet -ErrorAction SilentlyContinue
& "$env:windir\System32\Dism.exe" /Online /Cleanup-Image /ScanHealth
if ($FonteWindows) {
    # A ISO tem varias edicoes (Home, Pro...): usar o indice da MESMA edicao instalada
    $indice = 1
    if ($FonteWindows -match '\.(wim|esd)$') {
        $edicao = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
        foreach ($img in (Get-WindowsImage -ImagePath $FonteWindows -ErrorAction SilentlyContinue)) {
            $det = Get-WindowsImage -ImagePath $FonteWindows -Index $img.ImageIndex -ErrorAction SilentlyContinue
            if ($det -and $det.EditionId -eq $edicao) { $indice = $img.ImageIndex; Write-Host "Edicao instalada: $edicao -> indice $indice ($($img.ImageName))"; break }
        }
    }
    $fonte = if ($FonteWindows -match '\.wim$') { "wim:$($FonteWindows):$indice" } elseif ($FonteWindows -match '\.esd$') { "esd:$($FonteWindows):$indice" } else { $FonteWindows }
    Write-Host "Usando a fonte: $fonte"
    & "$env:windir\System32\Dism.exe" /Online /Cleanup-Image /RestoreHealth /Source:$fonte /LimitAccess
} elseif ($online) {
    & "$env:windir\System32\Dism.exe" /Online /Cleanup-Image /RestoreHealth
} else {
    Write-Host 'SEM INTERNET e sem -FonteWindows: o DISM /RestoreHealth foi pulado.' -ForegroundColor Yellow
    Write-Host 'Conecte a internet (depois da limpeza) ou informe uma ISO: Reparar-Windows.ps1 -FonteWindows D:\sources\install.wim' -ForegroundColor Yellow
}
$dism = $LASTEXITCODE

Etapa '3/4 SFC novamente'
& "$env:windir\System32\sfc.exe" /scannow

Etapa '4/4 Busca e menu Iniciar'
# Politicas que desativam a busca (comuns em "otimizadores" e em instrucoes de cracks)
foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Explorer') {
    if (Test-Path $k) {
        Write-Host "Politicas em ${k}:" -ForegroundColor Yellow
        (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Write-Host "   $($_.Name) = $($_.Value)" }
    }
}
# Servico Windows Search
$ws = Get-Service WSearch -ErrorAction SilentlyContinue
if ($ws) {
    Write-Host "Servico Windows Search: $($ws.Status), inicio $($ws.StartType)"
    if ($ws.StartType -eq 'Disabled') { Set-Service WSearch -StartupType Automatic; Write-Host '   reativado (estava DESATIVADO)' -ForegroundColor Green }
    if ($ws.Status -ne 'Running') { Start-Service WSearch -ErrorAction SilentlyContinue; Write-Host "   iniciado: $((Get-Service WSearch).Status)" }
}
# Re-registrar menu Iniciar e busca (Windows 11: MicrosoftWindows.Client.CBS; Windows 10: Microsoft.Windows.Search)
$pacotes = 'MicrosoftWindows.Client.CBS', 'MicrosoftWindows.Client.Core', 'Microsoft.Windows.StartMenuExperienceHost',
           'Microsoft.Windows.ShellExperienceHost', 'Microsoft.Windows.Search', 'Microsoft.Windows.Cortana'
foreach ($n in $pacotes) {
    foreach ($pk in (Get-AppxPackage -AllUsers -Name $n -ErrorAction SilentlyContinue)) {
        $man = Join-Path $pk.InstallLocation 'AppXManifest.xml'
        if (-not (Test-Path $man)) { continue }
        try { Add-AppxPackage -DisableDevelopmentMode -Register $man -ErrorAction Stop; Write-Host "Re-registrado: $($pk.Name)" -ForegroundColor Green }
        catch { Write-Host "Falha ao re-registrar $($pk.Name): $($_.Exception.Message)" -ForegroundColor Yellow }
    }
}
Write-Host ''
Write-Host "SFC: codigo $sfc1 | DISM: codigo $dism (0 = sucesso)"
Write-Host 'REINICIE o computador para concluir. Se a busca continuar sem funcionar, envie este log.' -ForegroundColor Cyan
Stop-Transcript | Out-Null
Write-Host "Log: $log" -ForegroundColor Green
