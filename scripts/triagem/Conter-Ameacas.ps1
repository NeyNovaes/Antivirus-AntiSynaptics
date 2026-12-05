<#
.SYNOPSIS
    Contencao do Neshta e do njRAT (Windows.exe) no PC DESKTOP-9N3NVKU.

.DESCRIPTION
    NESHTA (Virus:Win32/Neshta, 41.472 bytes): instala C:\Windows\svchost.com e muda a
    associacao dos .exe para que TODO programa aberto passe por ele (e seja reinfectado).
    Ordem segura:
      1. Conserta a associacao dos .exe para o padrao do Windows ("%1" %*) e confere.
      2. So depois move o svchost.com e o directx.sys para a quarentena.
      (Apagar o svchost.com antes de consertar o registro impediria abrir QUALQUER programa.)

    njRAT (Windows.exe, SHA-256 B107529C...346D2, servidor ecutuning.ddns.net):
      - Remove a inicializacao automatica (pasta Inicializar, chaves Run) e as copias.
      - Remove a variavel SEE_MASK_NOZONECHECKS e desativa regras de firewall do arquivo.
      - Finaliza o processo SO se ele nao estiver marcado como "processo critico"
        (finalizar um processo critico derruba o Windows com tela azul). Se estiver,
        o reinicio encerra o processo com seguranca.

    Tudo vai para C:\AntiSynaptics\Quarentena\Contencao_<data>\ (nada e apagado de vez).
    Relatorio com instrucoes para desfazer: C:\Contencao_<PC>_<data>.txt
#>
$ErrorActionPreference = 'Continue'
$inicio = Get-Date
$carimbo = $inicio.ToString('yyyyMMdd_HHmmss')
$quarentena = "$env:SystemDrive\AntiSynaptics\Quarentena\Contencao_$carimbo"
$relatorio = Join-Path "$env:SystemDrive\" ("Contencao_{0}_{1}.txt" -f $env:COMPUTERNAME, $carimbo)
$R = New-Object System.Text.StringBuilder
function L([string]$t = '', [string]$cor = 'Gray') { [void]$R.AppendLine($t); Write-Host $t -ForegroundColor $cor }
$desfazer = New-Object System.Collections.Generic.List[string]
$reiniciar = $false

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) { Write-Host 'Execute como administrador (use o Executar-Contencao.cmd).' -ForegroundColor Red; exit 1 }

function Move-Quarentena([string]$p) {
    $destino = Join-Path $quarentena (($p -replace '^([A-Za-z]):', '$1') + '.vir')
    New-Item -ItemType Directory -Force -Path (Split-Path $destino) | Out-Null
    try { (Get-Item -LiteralPath $p -Force).Attributes = 'Normal' } catch { }
    Move-Item -LiteralPath $p -Destination $destino -Force -ErrorAction Stop
    $desfazer.Add("Move-Item -LiteralPath '$destino' -Destination '$p'")
    return $destino
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Critico {
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int classe, ref int valor, int tam, IntPtr ret);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int acesso, bool herdar, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    // -1 = nao foi possivel verificar; 0 = normal; 1 = processo critico
    public static int Verificar(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return -1;
        try { int v = 0; return NtQueryInformationProcess(h, 29, ref v, 4, IntPtr.Zero) == 0 ? (v != 0 ? 1 : 0) : -1; }
        finally { CloseHandle(h); }
    }
}
'@

L "CONTENCAO NESHTA + njRAT - $env:COMPUTERNAME - $($inicio.ToString('dd/MM/yyyy HH:mm'))" 'Cyan'
L "Quarentena: $quarentena"

# ===========================================================================
# 1. NESHTA
# ===========================================================================
L ''; L '=== 1. NESHTA ===' 'Cyan'
$padraoExe = '"%1" %*'
$chavesExe = @(
    'HKLM:\SOFTWARE\Classes\exefile\shell\open\command',
    'HKLM:\SOFTWARE\WOW6432Node\Classes\exefile\shell\open\command'
)
Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
    $chavesExe += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Classes\exefile\shell\open\command"
}
$registroOk = $true
foreach ($k in $chavesExe) {
    if (-not (Test-Path $k)) { continue }
    $atual = (Get-ItemProperty -Path $k -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    if ($null -eq $atual) { continue }
    if ($atual -eq $padraoExe) { L "Associacao dos .exe OK em $k ($atual)" 'Green'; continue }
    L "Associacao dos .exe ALTERADA em ${k}: $atual" 'Yellow'
    try {
        if ($k -like 'Registry::HKEY_USERS*') {
            # Sobrescrita por usuario nao existe por padrao: remover o valor volta ao padrao do sistema
            Remove-ItemProperty -Path $k -Name '(default)' -ErrorAction Stop
            L "   valor removido (volta a usar o padrao do Windows)" 'Green'
        } else {
            Set-ItemProperty -Path $k -Name '(default)' -Value $padraoExe -ErrorAction Stop
            $conf = (Get-ItemProperty -Path $k -Name '(default)').'(default)'
            if ($conf -ne $padraoExe) { throw "valor apos a correcao: $conf" }
            L "   corrigido para $padraoExe (conferido)" 'Green'
        }
        $desfazer.Add("Set-ItemProperty -Path '$k' -Name '(default)' -Value '$($atual -replace "'", "''")'")
    } catch { $registroOk = $false; L "   FALHA ao corrigir: $($_.Exception.Message)" 'Red' }
}

$neshtaArqs = @("$env:windir\svchost.com", "$env:windir\directx.sys")
Get-ChildItem 'C:\Users' -Directory -Force | ForEach-Object {
    $neshtaArqs += Join-Path $_.FullName 'AppData\Local\Temp\tmp5023.tmp'
    $neshtaArqs += Join-Path $_.FullName 'AppData\Local\Temp\3582-490'
}
$neshtaArqs += "$env:windir\Temp\tmp5023.tmp"
if (-not $registroOk) {
    L 'A associacao dos .exe NAO foi corrigida: por seguranca o svchost.com NAO sera movido.' 'Red'
} else {
    # Finalizar svchost.com em execucao (nao e processo critico)
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -ieq "$env:windir\svchost.com" } | ForEach-Object {
        try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; L "Processo svchost.com finalizado (PID $($_.ProcessId))" 'Green' } catch { L "FALHA ao finalizar svchost.com: $($_.Exception.Message)" 'Red' }
    }
    foreach ($p in $neshtaArqs) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $item = Get-Item -LiteralPath $p -Force
        if ($item.PSIsContainer) {
            try { $d = Move-Quarentena $p; L "Pasta do Neshta movida: $p -> $d" 'Green' } catch { L "FALHA ao mover ${p}: $($_.Exception.Message)" 'Red' }
            continue
        }
        if ($p -like '*svchost.com') {
            # Confirma que e o Neshta antes de mover
            $txt = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($p))
            if ($txt -notmatch 'Neshta') { L "ATENCAO: $p existe mas nao contem a marca do Neshta. NAO movido; me envie o relatorio." 'Yellow'; continue }
            L "Confirmado: $p e o Neshta ($($item.Length) bytes, SHA-256 $((Get-FileHash -LiteralPath $p).Hash))"
        }
        try { $d = Move-Quarentena $p; L "Movido: $p -> $d" 'Green' } catch { L "FALHA ao mover ${p}: $($_.Exception.Message)" 'Red'; $reiniciar = $true }
    }
}

# ===========================================================================
# 2. njRAT (Windows.exe)
# ===========================================================================
L ''; L '=== 2. njRAT (Windows.exe) ===' 'Cyan'
$hashNjrat = 'B107529CCC4A4AD32AB1BD60EF6AE6B1CEBC5E5252C0A6CD53A0CF6028E346D2'
$copias = New-Object System.Collections.Generic.List[string]
Get-ChildItem 'C:\Users' -Directory -Force | ForEach-Object {
    foreach ($sub in 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup', 'AppData\Roaming\Microsoft\Windows\Templates', 'AppData\Roaming', 'AppData\Local\Temp') {
        $dir = Join-Path $_.FullName $sub
        Get-ChildItem -LiteralPath $dir -Filter '*.exe' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ((Get-FileHash -LiteralPath $_.FullName).Hash -eq $hashNjrat) { $copias.Add($_.FullName) }
        }
    }
}
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -Filter '*.exe' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if ((Get-FileHash -LiteralPath $_.FullName).Hash -eq $hashNjrat) { $copias.Add($_.FullName) }
}
L "Copias do njRAT encontradas (pelo SHA-256): $($copias.Count)"

# Processos: finalizar somente se nao for critico
foreach ($pr in (Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $copias -contains $_.ExecutablePath })) {
    $c = [Critico]::Verificar([int]$pr.ProcessId)
    if ($c -eq 0) {
        try { Stop-Process -Id $pr.ProcessId -Force -ErrorAction Stop; L "Processo $($pr.Name) (PID $($pr.ProcessId)) finalizado" 'Green' }
        catch { L "FALHA ao finalizar PID $($pr.ProcessId): $($_.Exception.Message)" 'Red'; $reiniciar = $true }
    } else {
        $motivo = if ($c -eq 1) { 'esta marcado como PROCESSO CRITICO (finalizar causaria tela azul)' } else { 'nao foi possivel verificar se e critico' }
        L "Processo $($pr.Name) (PID $($pr.ProcessId)) NAO finalizado: $motivo. Sera encerrado no reinicio." 'Yellow'
        $reiniciar = $true
    }
}

# Inicializacao automatica: atalhos na pasta Inicializar e chaves Run apontando para as copias
$nomesCopias = $copias | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object -Unique
$shell = New-Object -ComObject WScript.Shell
$pastasInicio = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + (Get-ChildItem 'C:\Users' -Directory -Force | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
foreach ($pi in $pastasInicio) {
    Get-ChildItem -LiteralPath $pi -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $alvo = $shell.CreateShortcut($_.FullName).TargetPath
        if ($alvo -and ($copias -contains $alvo)) {
            try { $d = Move-Quarentena $_.FullName; L "Atalho de inicializacao removido: $($_.FullName)" 'Green' } catch { L "FALHA no atalho $($_.FullName): $($_.Exception.Message)" 'Red' }
        }
    }
}
$raizes = @('Registry::HKEY_LOCAL_MACHINE') + @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($rz in $raizes) {
    foreach ($ch in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
        $k = "$rz\$ch"
        if (-not (Test-Path $k)) { continue }
        $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
        foreach ($pp in $props) {
            $v = "$($pp.Value)"
            $bate = $false
            foreach ($c in $copias) { if ($v -like "*$c*") { $bate = $true } }
            if (-not $bate) { continue }
            try {
                Remove-ItemProperty -Path $k -Name $pp.Name -ErrorAction Stop
                L "Chave Run removida: $k\$($pp.Name) = $v" 'Green'
                $desfazer.Add("New-ItemProperty -Path '$k' -Name '$($pp.Name)' -Value '$($v -replace "'", "''")' -PropertyType String")
            } catch { L "FALHA na chave Run $k\$($pp.Name): $($_.Exception.Message)" 'Red' }
        }
    }
    # Variavel usada pelo njRAT para desativar o aviso de arquivo baixado da internet
    $env1 = "$rz\Environment"
    if ($rz -ne 'Registry::HKEY_LOCAL_MACHINE' -and (Test-Path $env1)) {
        $val = (Get-ItemProperty $env1 -Name 'SEE_MASK_NOZONECHECKS' -ErrorAction SilentlyContinue).SEE_MASK_NOZONECHECKS
        if ($null -ne $val) {
            Remove-ItemProperty -Path $env1 -Name 'SEE_MASK_NOZONECHECKS'
            L "Variavel SEE_MASK_NOZONECHECKS removida de $env1" 'Green'
            $desfazer.Add("New-ItemProperty -Path '$env1' -Name 'SEE_MASK_NOZONECHECKS' -Value '$val' -PropertyType String")
        }
    }
}
$sysEnv = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$val = (Get-ItemProperty $sysEnv -Name 'SEE_MASK_NOZONECHECKS' -ErrorAction SilentlyContinue).SEE_MASK_NOZONECHECKS
if ($null -ne $val) {
    Remove-ItemProperty -Path $sysEnv -Name 'SEE_MASK_NOZONECHECKS'
    L "Variavel SEE_MASK_NOZONECHECKS removida do sistema" 'Green'
    $desfazer.Add("New-ItemProperty -Path '$sysEnv' -Name 'SEE_MASK_NOZONECHECKS' -Value '$val' -PropertyType String")
}

# Regras de firewall liberando as copias (desativar, nao excluir)
foreach ($f in (Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -and ($copias -contains [Environment]::ExpandEnvironmentVariables($_.Program)) })) {
    $regra = $f | Get-NetFirewallRule
    foreach ($rg in $regra) {
        Disable-NetFirewallRule -Name $rg.Name
        L "Regra de firewall desativada: $($rg.DisplayName) ($($f.Program))" 'Green'
        $desfazer.Add("Enable-NetFirewallRule -Name '$($rg.Name)'")
    }
}

# Mover as copias (funciona mesmo com o processo em execucao, no mesmo disco)
foreach ($c in $copias) {
    try { $d = Move-Quarentena $c; L "Copia do njRAT movida: $c -> $d" 'Green' }
    catch { L "FALHA ao mover ${c}: $($_.Exception.Message)" 'Red'; $reiniciar = $true }
}

# ===========================================================================
L ''; L '=== RESULTADO ===' 'Cyan'
L 'PARA DESFAZER (PowerShell como administrador):'
if ($desfazer.Count) { foreach ($d in $desfazer) { L "   $d" } } else { L '   (nada foi alterado)' }
L ''
L 'IMPORTANTE ATE A PROXIMA ETAPA:' 'Yellow'
L ' - REINICIE o computador agora.' 'Yellow'
L ' - Depois do reinicio, NAO abra programas das pastas Desktop, Documentos e Downloads que nao' 'Yellow'
L '   tenham assinatura digital: os infectados pelo Neshta reinstalam o virus ao serem abertos.' 'Yellow'
L ' - Mantenha o PC desconectado da internet.' 'Yellow'
[IO.File]::WriteAllText($relatorio, $R.ToString(), (New-Object Text.UTF8Encoding($true)))
Write-Host ''
Write-Host "Relatorio: $relatorio" -ForegroundColor Green
