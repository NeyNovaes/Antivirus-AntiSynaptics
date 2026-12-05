<#
.SYNOPSIS
    Remove (move para a quarentena) os updaters SEM ASSINATURA do Google e do Telegram
    encontrados na triagem de 05/12/2026 no PC DESKTOP-9N3NVKU.

.DESCRIPTION
    Por seguranca, so age sobre um arquivo se:
      - ele existir no caminho esperado,
      - o SHA-256 for EXATAMENTE o do relatorio da triagem, e
      - continuar SEM assinatura digital valida.
    Se algo for diferente, o arquivo NAO e tocado e o motivo vai para o relatorio.

    O que faz (tudo reversivel):
      1. Finaliza processos que estejam rodando a partir desses arquivos.
      2. Desativa (sem excluir) servicos e tarefas agendadas que apontam para eles.
      3. Move os arquivos para C:\AntiSynaptics\Quarentena\Manual_<data>\ (extensao .vir).
    O relatorio C:\Remocao_<PC>_<data>.txt traz as instrucoes para desfazer.
#>
$ErrorActionPreference = 'Continue'
$inicio = Get-Date
$carimbo = $inicio.ToString('yyyyMMdd_HHmmss')
$quarentena = "$env:SystemDrive\AntiSynaptics\Quarentena\Manual_$carimbo"
$relatorio = Join-Path "$env:SystemDrive\" ("Remocao_{0}_{1}.txt" -f $env:COMPUTERNAME, $carimbo)
$R = New-Object System.Text.StringBuilder
function L([string]$t = '') { [void]$R.AppendLine($t); Write-Host $t }

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ehAdmin) { Write-Host 'Execute como administrador (use o Executar-Remocao-Updaters.cmd).' -ForegroundColor Red; exit 1 }

# Alvos: padrao de caminho + SHA-256 exato do relatorio da triagem
$alvos = @(
    @{ Nome = 'Google Updater'; Caminho = "${env:ProgramFiles(x86)}\Google\GoogleUpdater\159.0.8140.0\updater.exe"
       SHA256 = '5F2BEF12762D4F9CB2FE4B0F01004854D283D7EC7F5D4DB7D0BDD7CDB13A09E5' },
    @{ Nome = 'Telegram Updater'; Caminho = 'C:\Users\*\AppData\Roaming\Telegram Desktop\Updater.exe'
       SHA256 = '3DE335D00F83C01923BC3D8DA4B6E506120D1F118E3034D91AF671AC134A43AF' },
    @{ Nome = 'Telegram Updater (temporario)'; Caminho = 'C:\Users\*\AppData\Roaming\Telegram Desktop\tupdates\temp\Updater.exe'
       SHA256 = '97459E5587C3B28CD5F49AEFCA926CA258B1976204DFA261E3FA74CC658E0765' }
)

L "REMOCAO DOS UPDATERS SEM ASSINATURA - $env:COMPUTERNAME - $($inicio.ToString('dd/MM/yyyy HH:mm'))"
L "Quarentena: $quarentena"
L ''
$desfazer = New-Object System.Collections.Generic.List[string]

foreach ($a in $alvos) {
    $arquivos = @(Get-ChildItem -Path $a.Caminho -Force -File -ErrorAction SilentlyContinue)
    if (-not $arquivos.Count) { L "[$($a.Nome)] nao encontrado em $($a.Caminho) - nada a fazer."; continue }
    foreach ($f in $arquivos) {
        $p = $f.FullName
        L "[$($a.Nome)] $p"
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        if ($hash -ne $a.SHA256) { L "   NAO REMOVIDO: o SHA-256 mudou ($hash). O arquivo nao e mais o do relatorio."; continue }
        if ($sig.Status -eq 'Valid') { L "   NAO REMOVIDO: agora tem assinatura valida ($($sig.SignerCertificate.Subject))."; continue }
        L "   Conferido: SHA-256 igual ao relatorio e assinatura '$($sig.Status)'."

        # 1. Processos
        Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $p } | ForEach-Object {
            try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; L "   Processo finalizado: PID $($_.ProcessId)" }
            catch { L "   FALHA ao finalizar PID $($_.ProcessId): $($_.Exception.Message)" }
        }
        # 2. Servicos (desativar, nao excluir)
        Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -like "*$p*" } | ForEach-Object {
            $nome = $_.Name; $modo = $_.StartMode
            try {
                if ($_.State -eq 'Running') { Stop-Service -Name $nome -Force -ErrorAction Stop }
                Set-Service -Name $nome -StartupType Disabled -ErrorAction Stop
                L "   Servico desativado: $nome (estava '$modo')"
                $tipo = switch ($modo) { 'Auto' { 'Automatic' } 'Manual' { 'Manual' } default { 'Manual' } }
                $desfazer.Add("Set-Service -Name '$nome' -StartupType $tipo")
            } catch { L "   FALHA ao desativar o servico ${nome}: $($_.Exception.Message)" }
        }
        # 2b. Tarefas agendadas (desativar, nao excluir)
        Get-ScheduledTask | Where-Object { $_.Actions | Where-Object { $_.Execute -and $_.Execute.Trim('"') -ieq $p } } | ForEach-Object {
            try {
                Disable-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction Stop | Out-Null
                L "   Tarefa desativada: $($_.TaskPath)$($_.TaskName)"
                $desfazer.Add("Enable-ScheduledTask -TaskPath '$($_.TaskPath)' -TaskName '$($_.TaskName)'")
            } catch { L "   FALHA ao desativar a tarefa $($_.TaskName): $($_.Exception.Message)" }
        }
        # 3. Mover para a quarentena
        $destino = Join-Path $quarentena (($p -replace '^([A-Za-z]):', '$1') + '.vir')
        try {
            New-Item -ItemType Directory -Force -Path (Split-Path $destino) | Out-Null
            Move-Item -LiteralPath $p -Destination $destino -Force -ErrorAction Stop
            L "   MOVIDO para a quarentena: $destino"
            $desfazer.Add("Move-Item -LiteralPath '$destino' -Destination '$p'")
        } catch { L "   FALHA ao mover: $($_.Exception.Message)" }
    }
    L ''
}

L 'PARA DESFAZER (PowerShell como administrador):'
if ($desfazer.Count) { foreach ($d in $desfazer) { L "   $d" } } else { L '   (nada foi alterado)' }
L ''
L 'Observacoes:'
L ' - Google: o Chrome continua funcionando; so a atualizacao automatica para. Para voltar a atualizar,'
L '   reinstale o Chrome a partir de google.com/chrome (o instalador oficial e assinado).'
L ' - Telegram: continua funcionando; para atualizar, baixe a versao oficial em desktop.telegram.org.'
[IO.File]::WriteAllText($relatorio, $R.ToString(), (New-Object Text.UTF8Encoding($true)))
Write-Host ''
Write-Host "Relatorio: $relatorio" -ForegroundColor Green
