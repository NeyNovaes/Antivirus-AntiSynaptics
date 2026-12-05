<#
.SYNOPSIS
    Diagnostico interno de arquivos suspeitos (SOMENTE LEITURA).

.DESCRIPTION
    Para cada arquivo: hashes, assinatura, estrutura PE (secoes, dados extras no fim,
    .NET), arvore COMPLETA de recursos, posicao das marcas do Synaptics/Mofksys,
    executaveis embutidos e textos internos (enderecos, URLs, caminhos, chaves de
    registro, textos em Base64 decodificados).

    Nao executa, nao altera e nao apaga nenhum arquivo.
    Relatorio: C:\Diagnostico_<PC>_<data>.txt

.PARAMETER Arquivos
    Arquivos extras para analisar (alem da lista padrao do caso atual).
#>
[CmdletBinding()]
param([string[]]$Arquivos = @())

$ErrorActionPreference = 'SilentlyContinue'
$inicio = Get-Date
$Arquivos = @($Arquivos | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().Trim('"', "'") } | Where-Object { $_ })
$saida = Join-Path "$env:SystemDrive\" ("Diagnostico_{0}_{1}.txt" -f $env:COMPUTERNAME, $inicio.ToString('yyyyMMdd_HHmmss'))
$Rel = New-Object System.Text.StringBuilder
function L([string]$t = '') { [void]$Rel.AppendLine($t) }
# Grava o que ja foi analisado (a cada arquivo), para nada se perder se algo travar.
$primeiraGravacao = $true
function Salvar {
    if ($script:primeiraGravacao) { [IO.File]::WriteAllText($saida, $Rel.ToString(), (New-Object Text.UTF8Encoding($true))); $script:primeiraGravacao = $false }
    else { [IO.File]::AppendAllText($saida, $Rel.ToString(), (New-Object Text.UTF8Encoding($false))) }
    [void]$Rel.Clear()
}
$latin1 = [Text.Encoding]::GetEncoding(28591)

# ---------------------------------------------------------------------------
# Arquivos do caso atual (cada padrao pode corresponder a varios usuarios)
# ---------------------------------------------------------------------------
$padroes = @(
    'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Windows.exe',
    'C:\Users\*\AppData\Roaming\Microsoft\Windows\Templates\Windows.exe',
    'C:\Users\*\AppData\Local\Temp\Synaptics.exe',
    'C:\Users\*\Desktop\PROGRAMAS VINNY\V8\EFILive_XCal.exe',
    'C:\Users\*\Desktop\PROGRAMAS VINNY\V8\EFILive_Explorer.exe',
    'C:\Users\*\Desktop\PROGRAMAS VINNY\WinHex portugues\WinHex portugues\HxD\unins000.exe',
    'C:\Users\*\Desktop\PASTA\xBusTRTool\xBusTRTool.exe',
    'C:\$Recycle.Bin\*\$RD18F6J.exe',
    'C:\$Recycle.Bin\*\$RL7H2M6.exe'
)
$lista = New-Object System.Collections.Generic.List[string]
foreach ($p in $padroes) { Get-ChildItem -Path $p -Force -File | ForEach-Object { $lista.Add($_.FullName) } }
foreach ($a in $Arquivos) { if ($a -and (Test-Path -LiteralPath $a)) { $lista.Add((Resolve-Path -LiteralPath $a).Path) } }

# ---------------------------------------------------------------------------
# Leitura do formato PE
# ---------------------------------------------------------------------------
function U16($b, $o) { [BitConverter]::ToUInt16($b, $o) }
function U32($b, $o) { [BitConverter]::ToUInt32($b, $o) }

function Get-Pe($b, [int]$off) {
    if ($off + 64 -gt $b.Length -or $b[$off] -ne 0x4D -or $b[$off + 1] -ne 0x5A) { return $null }
    $lf = [BitConverter]::ToInt32($b, $off + 0x3C)
    if ($lf -lt 4 -or $lf -gt 0x10000) { return $null }
    $pe = $off + $lf
    if ($pe + 24 -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe + 1] -ne 0x45 -or $b[$pe + 2] -ne 0 -or $b[$pe + 3] -ne 0) { return $null }
    $nsec = U16 $b ($pe + 6); $opt = U16 $b ($pe + 20); $mag = U16 $b ($pe + 24)
    if ($mag -ne 0x10b -and $mag -ne 0x20b) { return $null }
    $dd = if ($mag -eq 0x20b) { $pe + 24 + 112 } else { $pe + 24 + 96 }
    $secs = @(); $fim = 0
    for ($i = 0; $i -lt $nsec; $i++) {
        $s = $pe + 24 + $opt + 40 * $i
        if ($s + 40 -gt $b.Length) { break }
        $o = [pscustomobject]@{ Nome = $latin1.GetString($b, $s, 8).TrimEnd([char]0); VS = U32 $b ($s + 8); VA = U32 $b ($s + 12); RS = U32 $b ($s + 16); Raw = U32 $b ($s + 20) }
        $secs += $o
        if ($o.RS -gt 0 -and $o.Raw + $o.RS -gt $fim) { $fim = $o.Raw + $o.RS }
    }
    [pscustomobject]@{
        Off = $off; Secoes = $secs; FimSecoes = $fim; Bits = $(if ($mag -eq 0x20b) { 64 } else { 32 })
        RsrcRva = U32 $b ($dd + 16); RsrcTam = U32 $b ($dd + 20); CertOff = U32 $b ($dd + 32); CertTam = U32 $b ($dd + 36)
        Net = ((U32 $b ($dd + 112)) -ne 0); Data = [DateTimeOffset]::FromUnixTimeSeconds((U32 $b ($pe + 8))).LocalDateTime
    }
}

function Get-OffsetDeRva($pe, [long]$rva) {
    foreach ($s in $pe.Secoes) { if ($rva -ge $s.VA -and $rva -lt $s.VA + [Math]::Max($s.VS, $s.RS)) { return $pe.Off + $rva - $s.VA + $s.Raw } }
    return -1
}

function Get-Recursos($b, $pe) {
    $res = New-Object System.Collections.Generic.List[object]
    if (-not $pe.RsrcRva) { return $res }
    $base = Get-OffsetDeRva $pe $pe.RsrcRva
    if ($base -lt 0 -or $base -ge $b.Length) { return $res }
    $nomeTipos = @{ 1 = 'CURSOR'; 2 = 'BITMAP'; 3 = 'ICON'; 4 = 'MENU'; 5 = 'DIALOG'; 6 = 'STRING'; 7 = 'FONTDIR'; 8 = 'FONT'; 9 = 'ACCELERATOR'; 10 = 'RCDATA'; 11 = 'MESSAGETABLE'; 12 = 'GROUP_CURSOR'; 14 = 'GROUP_ICON'; 16 = 'VERSION'; 24 = 'MANIFEST' }
    function NomeEntrada([uint32]$id) {
        if ($id -band 0x80000000) {
            $o = $base + ($id -band 0x7FFFFFFF)
            if ($o + 2 -gt $b.Length) { return '?' }
            $n = U16 $b $o
            return [Text.Encoding]::Unicode.GetString($b, $o + 2, [Math]::Min($n * 2, $b.Length - $o - 2))
        }
        return "#$id"
    }
    $pilha = New-Object System.Collections.Stack
    $pilha.Push(@($base, 0, @()))
    $guarda = 0
    while ($pilha.Count -gt 0 -and $guarda -lt 5000) {
        $guarda++
        $item = $pilha.Pop(); $dir = $item[0]; $nivel = $item[1]; $caminho = $item[2]
        if ($dir + 16 -gt $b.Length) { continue }
        $qtd = (U16 $b ($dir + 12)) + (U16 $b ($dir + 14))
        for ($i = 0; $i -lt [Math]::Min($qtd, 4000); $i++) {
            $e = $dir + 16 + 8 * $i
            if ($e + 8 -gt $b.Length) { break }
            $id = U32 $b $e; $d = U32 $b ($e + 4)
            $nm = NomeEntrada $id
            if ($nivel -eq 0 -and -not ($id -band 0x80000000) -and $nomeTipos.ContainsKey([int]$id)) { $nm = $nomeTipos[[int]$id] }
            if ($d -band 0x80000000) { if ($nivel -lt 3) { $pilha.Push(@(($base + ($d -band 0x7FFFFFFF)), ($nivel + 1), ($caminho + $nm))) } }
            else {
                $de = $base + $d
                if ($de + 8 -gt $b.Length) { continue }
                $rva = U32 $b $de; $tam = U32 $b ($de + 4)
                $off = Get-OffsetDeRva $pe $rva
                $ini = ''
                if ($off -ge 0 -and $off + 16 -le $b.Length) { $ini = (($b[$off..($off + 15)] | ForEach-Object { $_.ToString('X2') }) -join ' ') }
                $res.Add([pscustomobject]@{ Caminho = (($caminho + $nm) -join ' / '); Offset = $off; Tamanho = $tam; Inicio = $ini; EhPE = ($off -ge 0 -and $null -ne (Get-Pe $b $off)) })
            }
        }
    }
    return $res
}

function Find-Todos($txt, [string]$padrao, [int]$max = 20) {
    $r = @(); $i = 0
    while ($r.Count -lt $max) { $i = $txt.IndexOf($padrao, $i, [StringComparison]::Ordinal); if ($i -lt 0) { break }; $r += $i; $i++ }
    return $r
}

function Get-Regiao($pe, [long]$off, [long]$len) {
    if ($pe.CertTam -and $off -ge $pe.CertOff -and $off -lt $pe.CertOff + $pe.CertTam) { return 'assinatura digital' }
    foreach ($s in $pe.Secoes) { if ($off -ge $s.Raw -and $off -lt $s.Raw + $s.RS) { return "secao $($s.Nome)" } }
    if ($off -ge $pe.FimSecoes) { return 'DADOS EXTRAS no fim do arquivo (overlay)' }
    return 'cabecalho'
}

# ---------------------------------------------------------------------------
L "DIAGNOSTICO DE ARQUIVOS - SOMENTE LEITURA (nada foi alterado)"
L ("Computador: {0}   Data: {1:dd/MM/yyyy HH:mm}" -f $env:COMPUTERNAME, $inicio)
L "Arquivos encontrados: $($lista.Count)"
$vistos = @{}
foreach ($arq in $lista) {
    Salvar
    Write-Host ("Analisando {0} ({1:N1} MB)" -f $arq, ((Get-Item -LiteralPath $arq -Force).Length / 1MB)) -ForegroundColor Cyan
    L; L ('#' * 90); L "# $arq"; L ('#' * 90)
    try { $b = [IO.File]::ReadAllBytes($arq) } catch { L "  ERRO ao ler: $($_.Exception.Message)"; continue }
    $sha = (Get-FileHash -LiteralPath $arq -Algorithm SHA256).Hash
    $it = Get-Item -LiteralPath $arq -Force
    L ("Tamanho: {0:N0} bytes | Criado: {1:dd/MM/yyyy HH:mm:ss} | Modificado: {2:dd/MM/yyyy HH:mm:ss} | Atributos: {3}" -f $b.Length, $it.CreationTime, $it.LastWriteTime, $it.Attributes)
    L "SHA256: $sha"
    L "MD5:    $((Get-FileHash -LiteralPath $arq -Algorithm MD5).Hash)"
    if ($vistos.ContainsKey($sha)) { L "(conteudo IDENTICO a $($vistos[$sha]) - analise omitida)"; continue }
    $vistos[$sha] = $arq
    $sig = Get-AuthenticodeSignature -LiteralPath $arq
    L "Assinatura: $($sig.Status) $(if ($sig.SignerCertificate) { '- ' + $sig.SignerCertificate.Subject })"
    $vi = $it.VersionInfo
    L "Versao: empresa='$($vi.CompanyName)' produto='$($vi.ProductName)' descricao='$($vi.FileDescription)' original='$($vi.OriginalFilename)' interno='$($vi.InternalName)' versao='$($vi.FileVersion)'"
    $zona = Get-Content -LiteralPath $arq -Stream Zone.Identifier
    if ($zona) { L "Marca de download: $($zona -join ' | ')" }

    $pe = Get-Pe $b 0
    if (-not $pe) { L 'Nao e um executavel PE.'; continue }
    L ("PE: {0} bits | .NET: {1} | data de compilacao: {2:dd/MM/yyyy HH:mm} | fim das secoes: {3:N0} | dados extras (overlay): {4:N0} bytes | assinatura em {5:N0} ({6:N0} bytes)" -f $pe.Bits, $pe.Net, $pe.Data, $pe.FimSecoes, ($b.Length - $pe.FimSecoes), $pe.CertOff, $pe.CertTam)
    L 'Secoes:'
    foreach ($s in $pe.Secoes) { L ("   {0,-9} raw={1,10:N0} tam={2,10:N0} va=0x{3:X}" -f $s.Nome, $s.Raw, $s.RS, $s.VA) }

    L 'Recursos (arvore completa):'
    $rec = Get-Recursos $b $pe
    if (-not $rec.Count) { L '   (nenhum)' }
    foreach ($r in ($rec | Select-Object -First 150)) {
        L ("   {0,-45} offset={1,10:N0} tam={2,10:N0} {3}{4}" -f $r.Caminho, $r.Offset, $r.Tamanho, $r.Inicio, $(if ($r.EhPE) { '  <== EXECUTAVEL EMBUTIDO' } else { '' }))
    }
    if ($rec.Count -gt 150) { L "   ... e mais $($rec.Count - 150) recursos" }

    $txt = $latin1.GetString($b)
    L 'Marcas de virus (posicao no arquivo -> regiao):'
    $marcas = [ordered]@{
        'Synaptics EXERESX (nome de recurso)' = $latin1.GetString([byte[]](7, 0) + [Text.Encoding]::Unicode.GetBytes('EXERESX'))
        'Synaptics EXEVSNX (nome de recurso)' = $latin1.GetString([byte[]](7, 0) + [Text.Encoding]::Unicode.GetBytes('EXEVSNX'))
        'Synaptics XLSM (nome de recurso)'    = $latin1.GetString([byte[]](4, 0) + [Text.Encoding]::Unicode.GetBytes('XLSM'))
        'Synaptics KBHKS (nome de recurso)'   = $latin1.GetString([byte[]](5, 0) + [Text.Encoding]::Unicode.GetBytes('KBHKS'))
        'Synaptics texto "Synaptics.exe"'     = 'Synaptics.exe'
        'Mofksys MSVBVM60.DLL'                = 'MSVBVM60.DLL'
        'Mofksys TJprojMain (UTF-16)'         = $latin1.GetString([Text.Encoding]::Unicode.GetBytes('TJprojMain'))
    }
    foreach ($k in $marcas.Keys) {
        $pos = Find-Todos $txt $marcas[$k] 10
        if ($pos.Count) { L ("   {0,-38} {1}" -f $k, (($pos | ForEach-Object { "{0:N0} ({1})" -f $_, (Get-Regiao $pe $_ 0) }) -join '; ')) }
    }
    L 'Executaveis (MZ/PE) embutidos:'
    $mzs = Find-Todos $txt 'MZ' 400 | Where-Object { $_ -gt 0 -and $null -ne (Get-Pe $b $_) } | Select-Object -First 15
    if (-not $mzs) { L '   (nenhum)' }
    foreach ($m in $mzs) { $p2 = Get-Pe $b $m; L ("   offset {0,12:N0} ({1}) - PE {2} bits, .NET {3}, compilado {4:dd/MM/yyyy}" -f $m, (Get-Regiao $pe $m 0), $p2.Bits, $p2.Net, $p2.Data) }

    # Textos internos
    $interessante = '(?i)https?://|ftp://|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|ddns|no-ip|duckdns|ngrok|\.onion|@|smtp|pastebin|discord|telegram|' +
        'hkey_|software\\|currentversion\\run|\\startup|\\appdata|\\temp\\|\.exe\b|\.dll\b|\.bat\b|\.vbs\b|\.ps1\b|cmd\.exe|powershell|schtasks|netsh|' +
        'firewall|mutex|password|senha|keylog|screenshot|webcam|stub|payload|inject|base64|\bport\b|:\d{2,5}\b'
    $todos = $b.Length -le 3MB
    Write-Host '   extraindo textos internos...' -ForegroundColor DarkGray
    # Busca incremental com remocao de repetidos por HashSet (rapida mesmo em arquivos grandes).
    $rxInt = New-Object Text.RegularExpressions.Regex($interessante)
    $rxLixo = New-Object Text.RegularExpressions.Regex('^[\W\d_]+$|^(.)\1{4,}$')
    $vistosTxt = New-Object 'System.Collections.Generic.HashSet[string]'
    $textos = New-Object System.Collections.Generic.List[string]
    $limite = [int][Math]::Min($b.Length, 64MB)
    $fontes = @(
        @($latin1.GetString($b, 0, $limite), '[\x20-\x7E]{6,}'),
        @([Text.Encoding]::Unicode.GetString($b, 0, $limite - ($limite % 2)), '[\x20-\x7E]{5,}')
    )
    foreach ($f in $fontes) {
        $m = [regex]::Match($f[0], $f[1])
        while ($m.Success -and $textos.Count -lt 2500) {
            $v = $m.Value
            if (($todos -or $rxInt.IsMatch($v)) -and -not $rxLixo.IsMatch($v) -and $vistosTxt.Add($v)) { $textos.Add($v) }
            $m = $m.NextMatch()
        }
    }
    $nota = if ($todos) { 'todos' } else { 'so os relevantes - arquivo grande' }
    if ($b.Length -gt $limite) { $nota += "; analisados os primeiros $([int]($limite / 1MB)) MB" }
    if ($textos.Count -ge 2500) { $nota += '; limitado a 2500' }
    L ("Textos internos ({0}, {1}):" -f $textos.Count, $nota)
    foreach ($t in $textos) { L "   $t" }
    # Base64 decodificavel em texto legivel (configuracoes de trojans costumam estar assim)
    $b64 = @($textos | Where-Object { $_ -match '^[A-Za-z0-9+/]{12,}={0,2}$' -and ($_.Length % 4) -eq 0 })
    if ($b64.Count) {
        L 'Base64 decodificado:'
        foreach ($x in ($b64 | Select-Object -First 200)) {
            try {
                $dec = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($x))
                if ($dec -match '^[\x20-\x7E\r\n\t]{4,}$') { L "   $x  =>  $dec" }
            } catch { }
        }
    }
    Salvar
}
L; L ("Concluido em {0:N0} s. Nenhum arquivo foi executado, alterado ou apagado." -f ((Get-Date) - $inicio).TotalSeconds)
Salvar
Write-Host ''
Write-Host "Relatorio: $saida" -ForegroundColor Green
