<#
.SYNOPSIS
    Reativa o Windows Defender protegendo as ferramentas automotivas com exclusoes.

.DESCRIPTION
    Rode SOMENTE depois de limpar o PC com o AntiSynaptics (opcao [1] sem infectados).

    Ordem:
      1. EXCLUSOES primeiro: identifica as pastas das ferramentas automotivas (programas
         instalados do ramo, interfaces J2534, pastas tipicas) e mostra a lista para voce
         revisar. Pastas amplas (C:\, Windows, Program Files, ProgramData, Users, Desktop,
         Downloads, Temp, AppData) NUNCA sao excluidas.
         As exclusoes sao gravadas por politica (funcionam mesmo com o Defender desligado)
         e, depois de religado, tambem pelo proprio Defender.
      2. Desfaz o que desligou o Defender: "Debugger" (IFEO) nos programas do Defender,
         politicas que o desativam e servicos desabilitados.
      3. Religa a protecao, tenta atualizar as definicoes e mostra o estado final.

    Relatorio com tudo o que mudou e como desfazer: C:\Defender_<PC>_<data>.txt
#>
$ErrorActionPreference = 'Continue'
$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) { Write-Host 'Execute como administrador (use o Executar-Reativar-Defender.cmd).' -ForegroundColor Red; exit 1 }

$inicio = Get-Date
$relatorio = Join-Path "$env:SystemDrive\" ("Defender_{0}_{1}.txt" -f $env:COMPUTERNAME, $inicio.ToString('yyyyMMdd_HHmmss'))
$R = New-Object System.Text.StringBuilder
function L([string]$t = '', [string]$cor = 'Gray') { [void]$R.AppendLine($t); Write-Host $t -ForegroundColor $cor }
$desfazer = New-Object System.Collections.Generic.List[string]

# Mesmo criterio da triagem para reconhecer ferramentas automotivas
$RegexAutomotivo = '(?i)winols|\bevc\b|alientech|ksuite|\bkess|\bktag|ecm ?titanium|dimsport|trasdata|new ?genius|' +
    'magic ?motorsport|flex ?manager|\bmpps\b|galletto|pcm ?flash|pcm ?tuner|cmd ?flash|flashtec|bitbox|autotuner|' +
    'foxflash|kt ?200|ecu ?safe|immo|tactrix|ecuflash|openport|hondata|hp ?tuners|vcm ?suite|efilive|cobb|accessport|' +
    'vediamo|dts ?monaco|xentry|\bodis\b|vcds|ross-?tech|autel|maxi ?(sys|ecu|im)|x-?431|launch ?tech|xhorse|vvdi|' +
    'orange ?5|upa[- ]?usb|xprog|carprog|\btango\b|avdi|abrites|ds150|autocom|wurth|techstream|forscan|\binpa\b|\bista\b|' +
    'e-?sys|tunerpro|ecux|j2534|passthru|scanmatik|mongoose|drew ?tech|cardaq|nexiq|vas ?505|godiag|\becu|\bobd|elm ?327|' +
    'chip ?tun|remap|\btuning|\bdtc\b|eeprom|hex ?editor|hxd|winhex|010 ?editor|' +
    'vetronix|bosch|\bvci\b|gm ?mdi|\bmdi\b|\bjlr\b|\bsdd\b|ford motor|teradyne|actia|topdon|artidiag|vxdiag|allscanner|\bvcx\b|' +
    'bright ?star|facilitador|\bsps\b|\bdps\b|bitkey|cummins|insite|intelect|xdecoder|universalpatcher|xbustrtool|tlcsuite|' +
    'alphacalc|remochips|tabscan'

# Pastas que NUNCA podem ser excluidas (amplas demais: e onde virus costumam ficar)
$proibidas = @("$env:SystemDrive\", $env:windir, "$env:windir\System32", "$env:windir\SysWOW64", $env:ProgramFiles, ${env:ProgramFiles(x86)},
    $env:ProgramData, "$env:SystemDrive\Users", "$env:windir\Temp")
Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $u = $_.FullName
    $proibidas += $u
    # A area de trabalho NAO esta aqui: o usuario pediu para exclui-la (ver "pedido do usuario" abaixo)
    foreach ($s in 'Documents', 'Downloads', 'AppData', 'AppData\Local', 'AppData\Roaming', 'AppData\Local\Temp', 'Pictures', 'Music', 'Videos') { $proibidas += (Join-Path $u $s) }
}
$proibidas = $proibidas | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
function Test-Proibida([string]$p) {
    $n = $p.TrimEnd('\')
    if ($n.Length -le 3) { return $true }
    return [bool]($proibidas | Where-Object { $_ -ieq $n })
}

L "REATIVACAO DO WINDOWS DEFENDER - $env:COMPUTERNAME - $($inicio.ToString('dd/MM/yyyy HH:mm'))" 'Cyan'

# ===========================================================================
# 1. Levantamento das exclusoes
# ===========================================================================
L ''; L '=== 1. Exclusoes para as ferramentas automotivas ===' 'Cyan'
$candidatos = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
function Add-Candidato([string]$p, [string]$motivo) {
    if (-not $p) { return }
    $p = [Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"')).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $p)) { return }
    if (Test-Proibida $p) { return }
    if (-not $candidatos.ContainsKey($p)) { $candidatos[$p] = $motivo }
}
# Programas instalados
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($a in (Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object DisplayName)) {
        if ("$($a.DisplayName) $($a.Publisher) $($a.InstallLocation)" -notmatch $RegexAutomotivo) { continue }
        $dir = "$($a.InstallLocation)"
        if (-not $dir -and $a.DisplayIcon) { $ic = ("$($a.DisplayIcon)" -split ',')[0].Trim('"'); if ($ic) { $dir = Split-Path $ic -Parent } }
        Add-Candidato $dir "programa instalado: $($a.DisplayName)"
    }
}
# Interfaces J2534: pasta da DLL, ou so o arquivo se estiver em pasta do sistema
foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\PassThruSupport.04.04\*', 'HKLM:\SOFTWARE\PassThruSupport.04.04\*', 'HKLM:\SOFTWARE\WOW6432Node\PassThruSupport.05.00\*') {
    foreach ($j in (Get-ItemProperty $k -ErrorAction SilentlyContinue)) {
        $dll = "$($j.FunctionLibrary)"
        if (-not $dll) { continue }
        $dir = Split-Path $dll -Parent
        if (Test-Proibida $dir) { Add-Candidato $dll "DLL da interface J2534 $($j.Name)" }
        else { Add-Candidato $dir "interface J2534 $($j.Name)" }
    }
}
# Pastas com nome do ramo (raiz do disco, Program Files, ProgramData, Desktop e Documentos)
$raizes = @("$env:SystemDrive\", $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)
Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $raizes += (Join-Path $_.FullName 'Desktop'); $raizes += (Join-Path $_.FullName 'Documents') }
foreach ($r in $raizes) {
    if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
    $prof = if ($r -match '(?i)\\(Desktop|Documents)$') { 2 } else { 0 }
    Get-ChildItem -LiteralPath $r -Directory -Force -Recurse -Depth $prof -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $RegexAutomotivo } | ForEach-Object { Add-Candidato $_.FullName 'pasta de ferramenta automotiva' }
}
# Area de trabalho inteira de cada usuario: PEDIDO DO USUARIO.
# Atencao: com ela excluida, nada salvo ou baixado na area de trabalho e verificado pelo Defender.
Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Name -notin 'Default', 'Public', 'Default User', 'All Users' } |
    ForEach-Object {
    $dt = Join-Path $_.FullName 'Desktop'
    if (Test-Path -LiteralPath $dt) { $candidatos[$dt] = 'pedido do usuario - ATENCAO: nada na area de trabalho sera verificado' }
    $od = Join-Path $_.FullName 'OneDrive\Desktop'
    if (Test-Path -LiteralPath $od) { $candidatos[$od] = 'pedido do usuario (area de trabalho no OneDrive)' }
}

# Remover subpastas de pastas ja incluidas
$lista = New-Object System.Collections.Generic.List[string]
foreach ($p in $candidatos.Keys) {
    $coberto = $false
    foreach ($q in $lista) { if ($p.StartsWith($q + '\', [StringComparison]::OrdinalIgnoreCase)) { $coberto = $true; break } }
    if (-not $coberto) { $lista.Add($p) }
}

# Revisao pelo usuario
while ($true) {
    Write-Host ''
    Write-Host 'Pastas/arquivos que serao EXCLUIDOS da verificacao do Defender:' -ForegroundColor Yellow
    for ($i = 0; $i -lt $lista.Count; $i++) {
        $mot = if ($candidatos.ContainsKey($lista[$i])) { $candidatos[$lista[$i]] } else { 'adicionado por voce' }
        Write-Host ("  [{0,2}] {1}   ({2})" -f ($i + 1), $lista[$i], $mot)
    }
    Write-Host ''
    Write-Host '  ENTER = confirmar a lista' -ForegroundColor Cyan
    Write-Host '  numeros separados por virgula = REMOVER da lista (ex.: 3,7)' -ForegroundColor Cyan
    Write-Host '  + caminho = ADICIONAR uma pasta (ex.: +C:\Users\Usuario\Desktop\PROGRAMAS VINNY)' -ForegroundColor Cyan
    $resp = Read-Host '  Opcao'
    if ([string]::IsNullOrWhiteSpace($resp)) { break }
    if ($resp.Trim().StartsWith('+')) {
        $novo = $resp.Trim().Substring(1).Trim().Trim('"').TrimEnd('\')
        if (-not (Test-Path -LiteralPath $novo)) { Write-Host "  Nao encontrado: $novo" -ForegroundColor Red }
        elseif (Test-Proibida $novo) { Write-Host "  RECUSADO: $novo e amplo demais para ser excluido com seguranca. Indique uma subpasta." -ForegroundColor Red }
        else { $lista.Add($novo) }
        continue
    }
    $remover = $resp -split '[,; ]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ - 1 } | Sort-Object -Descending -Unique
    foreach ($ix in $remover) { if ($ix -ge 0 -and $ix -lt $lista.Count) { $lista.RemoveAt($ix) } }
}

# Gravar por politica (vale mesmo com o Defender desligado)
$polEx = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths'
New-Item -Path $polEx -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions' -Name 'Exclusions_Paths' -Value 1 -Type DWord
foreach ($p in $lista) {
    New-ItemProperty -Path $polEx -Name $p -Value '0' -PropertyType String -Force | Out-Null
    L "  Exclusao gravada: $p" 'Green'
    $desfazer.Add("Remove-ItemProperty -Path '$polEx' -Name '$($p -replace "'", "''")'")
}

# ===========================================================================
# 2. Desfazer o que desligou o Defender
# ===========================================================================
L ''; L '=== 2. Removendo o que desativou o Defender ===' 'Cyan'
# "Debugger" (IFEO) nos programas do Defender: o programa e substituido por outro ao abrir
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
foreach ($exe in 'MpCmdRun.exe', 'MsMpEng.exe', 'NisSrv.exe', 'MSASCui.exe', 'MSASCuiL.exe', 'SecurityHealthService.exe', 'SecurityHealthSystray.exe', 'SecHealthUI.exe', 'smartscreen.exe', 'MpDefenderCoreService.exe') {
    $k = Join-Path $ifeo $exe
    $d = (Get-ItemProperty -Path $k -Name Debugger -ErrorAction SilentlyContinue).Debugger
    if ($d) {
        Remove-ItemProperty -Path $k -Name Debugger
        L "  Removido Debugger de ${exe}: $d" 'Green'
        $desfazer.Add("Set-ItemProperty -Path '$k' -Name Debugger -Value '$($d -replace "'", "''")'")
    }
}
# Politicas que desativam o Defender (as exclusoes acima sao mantidas)
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
$valores = @{
    $pol = 'DisableAntiSpyware', 'DisableAntiVirus', 'DisableRoutinelyTakingAction', 'ServiceKeepAlive', 'AllowFastServiceStartup'
    "$pol\Real-Time Protection" = 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection'
    "$pol\Spynet" = 'SpynetReporting', 'SubmitSamplesConsent', 'DisableBlockAtFirstSeen'
    "$pol\Signature Updates" = 'ForceUpdateFromMU', 'UpdateOnStartUp'
    "$pol\UX Configuration" = 'Notification_Suppress', 'UILockdown'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Systray' = 'HideSystray'
}
foreach ($k in $valores.Keys) {
    if (-not (Test-Path $k)) { continue }
    foreach ($n in $valores[$k]) {
        $v = (Get-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue).$n
        if ($null -eq $v) { continue }
        Remove-ItemProperty -Path $k -Name $n
        L "  Politica removida: $k\$n = $v" 'Green'
        $desfazer.Add("New-ItemProperty -Path '$k' -Name '$n' -Value $v -PropertyType DWord -Force")
    }
}
# Servicos do Defender desabilitados
$inicioPadrao = @{ WinDefend = 2; WdNisSvc = 3; SecurityHealthService = 3; wscsvc = 2; WdFilter = 0; WdBoot = 0; WdNisDrv = 3 }
foreach ($s in $inicioPadrao.Keys) {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$s"
    if (-not (Test-Path $k)) { continue }
    $atual = (Get-ItemProperty -Path $k -Name Start -ErrorAction SilentlyContinue).Start
    if ($atual -eq 4) {
        try {
            Set-ItemProperty -Path $k -Name Start -Value $inicioPadrao[$s] -ErrorAction Stop
            L "  Servico $s reabilitado (Start 4 -> $($inicioPadrao[$s]))" 'Green'
            $desfazer.Add("Set-ItemProperty -Path '$k' -Name Start -Value 4")
        } catch { L "  Servico $s esta DESABILITADO e o Windows bloqueou a alteracao: $($_.Exception.Message)" 'Yellow' }
    }
}
# Chave protegida que o dControl tambem usa (fora de Policies)
$kd = 'HKLM:\SOFTWARE\Microsoft\Windows Defender'
$das = (Get-ItemProperty -Path $kd -Name DisableAntiSpyware -ErrorAction SilentlyContinue).DisableAntiSpyware
if ($das -eq 1) {
    try { Set-ItemProperty -Path $kd -Name DisableAntiSpyware -Value 0 -ErrorAction Stop; L "  $kd\DisableAntiSpyware 1 -> 0" 'Green' }
    catch { L "  $kd\DisableAntiSpyware = 1 e protegido. Use o dControl (ja limpo pelo AntiSynaptics) > 'Enable Windows Defender'." 'Yellow' }
}

# ===========================================================================
# 3. Religar
# ===========================================================================
L ''; L '=== 3. Religando a protecao ===' 'Cyan'
Start-Service WinDefend -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$st = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($st) {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction Stop
        L '  Protecao em tempo real ligada.' 'Green'
    } catch { L "  Nao foi possivel ligar a protecao em tempo real agora: $($_.Exception.Message)" 'Yellow' }
    foreach ($p in $lista) { try { Add-MpPreference -ExclusionPath $p -ErrorAction Stop } catch { } }
    try { Update-MpSignature -ErrorAction Stop; L '  Definicoes de virus atualizadas.' 'Green' }
    catch { L '  Definicoes NAO atualizadas (sem internet?). Atualize depois em Seguranca do Windows.' 'Yellow' }
    $st = Get-MpComputerStatus
    L ("  Antivirus ativo: {0} | Tempo real: {1} | Comportamento: {2} | Definicoes de: {3}" -f $st.AntivirusEnabled, $st.RealTimeProtectionEnabled, $st.BehaviorMonitorEnabled, $st.AntivirusSignatureLastUpdated)
} else {
    L '  O servico do Defender ainda nao respondeu. REINICIE o computador e rode este script de novo.' 'Yellow'
}

L ''
L 'PROXIMOS PASSOS:' 'Cyan'
L ' 1. Reinicie o computador e confira em Seguranca do Windows > Protecao contra virus e ameacas.'
L ' 2. Ligue a "Protecao contra adulteracao" nessa mesma tela (impede que virus desliguem o Defender).'
L ' 3. Faca uma verificacao rapida. Se o Defender colocar em quarentena alguma ferramenta legitima,'
L '    restaure-a em "Historico de protecao" e acrescente a pasta dela rodando este script de novo.'
L ''
L 'PARA DESFAZER (PowerShell como administrador):'
if ($desfazer.Count) { foreach ($d in $desfazer) { L "   $d" } } else { L '   (nada foi alterado)' }
[IO.File]::WriteAllText($relatorio, $R.ToString(), (New-Object Text.UTF8Encoding($true)))
Write-Host ''
Write-Host "Relatorio: $relatorio" -ForegroundColor Green
