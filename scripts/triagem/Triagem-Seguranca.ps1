<#
.SYNOPSIS
    Triagem de seguranca (SOMENTE LEITURA): identifica programas possivelmente maliciosos
    em execucao e em inicializacao automatica, e mede uso de CPU, RAM e disco.

.DESCRIPTION
    Este script NAO altera, NAO finaliza e NAO apaga nada. Ele apenas le informacoes do
    sistema e grava um relatorio para analise manual.

    Feito para PCs de programacao/reprogramacao/remap automotivo: ferramentas do ramo
    (WinOLS, KESS/KTAG, ECM Titanium, PCMFlash, Autotuner, interfaces J2534, drivers
    FTDI/CH340 etc.) sao identificadas automaticamente e marcadas como PRESERVAR.
    Muitas delas nao tem assinatura digital ou sao detectadas por antivirus; isso NAO
    significa que devam ser removidas.

    Saida (padrao em C:\):
      C:\Triagem_<PC>_<data>.txt   relatorio principal
      C:\Triagem_<PC>_<data>\      detalhes em .csv
      C:\Triagem_<PC>_<data>.zip   tudo junto, para enviar para analise

.PARAMETER SegundosAmostragem
    Tempo de medicao de CPU/RAM/disco por processo. Padrao: 60 segundos.
.PARAMETER DiasRecentes
    Janela para listar executaveis/scripts novos em pastas de usuario. Padrao: 30 dias.
.PARAMETER PastaSaida
    Onde gravar o relatorio. Padrao: C:\
.PARAMETER Investigar
    Nomes de processo/arquivo ou PIDs para investigacao detalhada (ex.: "Windows.exe").
    Processos com risco ALTO sao investigados automaticamente.
#>
[CmdletBinding()]
param(
    [int]$SegundosAmostragem = 60,
    [int]$DiasRecentes = 30,
    [string]$PastaSaida,
    [string[]]$Investigar = @()
)

$ErrorActionPreference = 'SilentlyContinue'
$VersaoTriagem = '1.0'
# aceita "a.exe,b.exe" ou varios argumentos
$Investigar = @($Investigar | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
$inicio = Get-Date
if (-not $PastaSaida) { $PastaSaida = "$env:SystemDrive\" }
$NomeTriagem = "Triagem_{0}_{1}" -f $env:COMPUTERNAME, $inicio.ToString('yyyyMMdd_HHmmss')
$RelatorioTxt = Join-Path $PastaSaida "$NomeTriagem.txt"     # relatorio principal (ex.: C:\Triagem_PC_data.txt)
$PastaSaida = Join-Path $PastaSaida $NomeTriagem              # detalhes em .csv
New-Item -ItemType Directory -Force -Path $PastaSaida -ErrorAction Stop | Out-Null

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$windir = $env:windir
$nucleos = [Environment]::ProcessorCount

function Write-Etapa([string]$t) { Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $t) -ForegroundColor Cyan }

# ============================================================================
# Regras
# ============================================================================

# Palavras que identificam o ramo automotivo (fabricantes, produtos, interfaces, drivers).
$RegexAutomotivo = '(?i)winols|\bevc\b|alientech|ksuite|\bkess|\bktag|ecm ?titanium|dimsport|trasdata|new ?genius|' +
    'magic ?motorsport|flex ?manager|\bmpps\b|galletto|pcm ?flash|pcm ?tuner|cmd ?flash|flashtec|bitbox|autotuner|' +
    'foxflash|kt ?200|ecu ?safe|immo|tactrix|ecuflash|openport|hondata|hp ?tuners|vcm ?suite|efilive|cobb|accessport|' +
    'vediamo|dts ?monaco|xentry|\bodis\b|vcds|ross-?tech|autel|maxi ?(sys|ecu|im)|x-?431|launch ?tech|xhorse|vvdi|' +
    'orange ?5|upa[- ]?usb|xprog|carprog|\btango\b|avdi|abrites|ds150|autocom|wurth|techstream|forscan|\binpa\b|\bista\b|' +
    'e-?sys|tunerpro|ecux|j2534|passthru|scanmatik|mongoose|drew ?tech|cardaq|nexiq|vas ?505|godiag|\becu|\bobd|elm ?327|' +
    'chip ?tun|remap|\btuning|\bdtc\b|eeprom|hex ?editor|hxd|winhex|010 ?editor|ftdi|prolific|ch34[01]|\bwch\b|cp210|silicon ?lab|' +
    'vetronix|bosch|\bvci\b|vci-ident|vciobserver|gm ?mdi|\bmdi\b|gm_mdi|\bjlr\b|\bsdd\b|protocolaccessserver|ford motor|\bids\b|' +
    'codeserved|xmlregistryd|tdsnetconfig|teradyne|actia|topdon|artidiag|vxdiag|allscanner|\bvcx|bright ?star|facilitador|\bsps\b|' +
    'flexihub|bitkey|grddrivers|aktiv-soft|cummins|xdecoder|ctz|universalpatcher|xbustrtool|tlcsuite|alphacalc|remochips'

$NomesSistema = 'svchost|explorer|lsass|csrss|winlogon|services|smss|spoolsv|conhost|dllhost|rundll32|taskhostw|' +
    'wininit|lsm|sihost|ctfmon|searchindexer|audiodg|dwm|fontdrvhost|runtimebroker|taskmgr|regsvr32|wmiprvse'

$PortasMineracao = @(3333, 4444, 5555, 6666, 7777, 8888, 9999, 14444, 14433, 45700, 45560, 20535, 10128)

$RegexComandoSuspeito = '(?i)-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|' +
    'invoke-webrequest|\biwr\b|invoke-expression|\biex\b|bitsadmin.*/transfer|certutil.*(-urlcache|-decode)|' +
    'mshta\s+(http|vbscript|javascript)|regsvr32.*/i:http|scrobj\.dll|rundll32.*(javascript|http|,#\d)|' +
    'wscript.*\.(js|vbs|jse|vbe)|cscript.*\.(js|vbs|jse|vbe)|-windowstyle\s+hidden|-w\s+hidden|-nop\b.*-w'

# Indicadores FORTES: especificos de virus/mineracao. FRACOS: servicos tambem usados por programadores.
$RegexIOC = '(?i)site50\.net|freedns\.afraid\.org|xredline|synaptics\.rar|supdate\.ini|stratum\+(tcp|ssl)|xmrig|' +
    'minexmr|supportxmr|nanopool|hashvault|2miners|nicehash|moneroocean|\.onion\b'
$RegexIOCFraco = '(?i)duckdns\.org|no-ip\.(com|org|biz)|ddns\.net|ngrok\.(io|app)|pastebin\.com/raw|' +
    'discord(app)?\.com/api/webhooks|portmap\.io|serveo\.net|api\.telegram\.org/bot'

# Nomes genericos que imitam o Windows (ex.: "Windows.exe"): nenhum programa legitimo da Microsoft usa.
$NomesImitacao = '(?i)^(windows|window|system|system32|sistema|winupdate|windowsupdate|winupdater|update|updater|' +
    'microsoft|msupdate|microsoftupdate|defender|windowsdefender|winsecurity|security|securityhealth|windowsservice|' +
    'winservice|service|services32|host|hostprocess|svhost|scvhost|svchosts|svch0st|svchost32|expl0rer|explorer32|' +
    'iexplorer|winlogin|winlogon32|csrs|csrss32|lsas|lsass32|taskmgr32|taskhost32|runtime|runtimebroker32|driver|' +
    'drivers|winsys|syswin|wininit32|dllhost32|conhost32|audiodg32|spoolsvc|system_update|windows_update)$'
# Subconjunto que nenhum fabricante legitimo usa, mesmo com assinatura propria.
$NomesImitacaoForte = '(?i)^(windows|window|system|system32|sistema|microsoft|windowsdefender|windowsupdate|winupdate|' +
    'msupdate|svhost|scvhost|svchosts|svch0st|svchost32|expl0rer|explorer32|winlogin|winlogon32|csrs|csrss32|lsas|lsass32)$'

$PaisesOfficeBrowser = '(?i)^(winword|excel|powerpnt|outlook|msaccess|acrord32|acrobat|foxitreader|chrome|msedge|firefox|opera|brave|iexplore|wmplayer)\.exe$'
$FilhosShell = '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil|schtasks|wmic)\.exe$'

# ============================================================================
# Utilitarios
# ============================================================================
$cacheArq = @{}
$latin1 = [Text.Encoding]::GetEncoding(28591)
$padraoMofVb = 'MSVBVM60.DLL'
# Fim das secoes do PE principal (o Neshta tem exatamente 41.472 bytes de secoes)
function Get-FimSecoes([byte[]]$b) {
    try {
        if ($b.Length -lt 64 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return -1 }
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ($pe -lt 4 -or $pe + 24 -gt $b.Length) { return -1 }
        $n = [BitConverter]::ToUInt16($b, $pe + 6); $opt = [BitConverter]::ToUInt16($b, $pe + 20); $fim = 0
        for ($s = 0; $s -lt $n; $s++) {
            $o = $pe + 24 + $opt + 40 * $s
            if ($o + 24 -gt $b.Length) { break }
            $f = [BitConverter]::ToUInt32($b, $o + 20) + [BitConverter]::ToUInt32($b, $o + 16)
            if ($f -gt $fim) { $fim = $f }
        }
        return $fim
    } catch { return -1 }
}
$padraoMofTj = $latin1.GetString([Text.Encoding]::Unicode.GetBytes('TJprojMain'))
# Nomes de recurso do Windows sao gravados como [uint16 tamanho] + texto UTF-16. Exigir o prefixo
# de tamanho (07 00) evita confundir com programas que apenas CONTEM o texto (ex.: o AntiSynaptics).
$padraoSynRes = $latin1.GetString([byte[]](7, 0) + [Text.Encoding]::Unicode.GetBytes('EXERESX'))
$padraoSynVer = $latin1.GetString([byte[]](7, 0) + [Text.Encoding]::Unicode.GetBytes('EXEVSNX'))
$DirsAutomotivos = New-Object System.Collections.Generic.List[string]

function Get-CaminhoDoComando([string]$cmd) {
    if ([string]::IsNullOrWhiteSpace($cmd)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    $c = $c -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$windir\" -replace '^(?i)system32\\', "$windir\System32\"
    if ($c.StartsWith('"')) {
        $f = $c.IndexOf('"', 1)
        if ($f -gt 1) { return $c.Substring(1, $f - 1) }
    }
    $m = [regex]::Match($c, '^(.+?\.(exe|dll|sys|scr|com|pif|bat|cmd|ps1|vbs|js|hta|jar))(\s|,|"|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}

function Test-CaminhoAutomotivo([string]$p) {
    if (-not $p) { return $false }
    foreach ($d in $DirsAutomotivos) { if ($p.StartsWith($d, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Get-LocalUsuario([string]$p) {
    if (-not $p) { return $null }
    $l = $p.ToLowerInvariant()
    if ($l -match '\\\$recycle\.bin\\') { return 'Lixeira' }
    if ($l -match '\\temp\\|\\tmp\\') { return 'Temp' }
    if ($l -match '\\appdata\\') { return 'AppData' }
    if ($l -match '\\downloads\\') { return 'Downloads' }
    if ($l -match '^[a-z]:\\users\\public\\') { return 'Users\Public' }
    if ($l -match '^[a-z]:\\programdata\\') { return 'ProgramData' }
    if ($l -match '^[a-z]:\\users\\[^\\]+\\desktop\\') { return 'Desktop' }
    return $null
}

# Informacoes de um arquivo (com cache): assinatura, versao, atributos e indicadores de virus.
function Get-InfoArquivo([string]$p) {
    if (-not $p) { return $null }
    $k = $p.ToLowerInvariant()
    if ($cacheArq.ContainsKey($k)) { return $cacheArq[$k] }
    $i = [ordered]@{
        Caminho = $p; Existe = $false; Assinatura = ''; Assinante = ''; Empresa = ''; Produto = ''; Descricao = ''
        NomeOriginal = ''; Tamanho = 0; Criado = $null; Modificado = $null; Oculto = $false; Familia = ''
        Automotivo = $false; MicrosoftAssinado = $false; SHA256 = ''
    }
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $it = Get-Item -LiteralPath $p -Force
        $i.Existe = $true
        $i.Tamanho = $it.Length
        $i.Criado = $it.CreationTime
        $i.Modificado = $it.LastWriteTime
        $i.Oculto = [bool]($it.Attributes -band [IO.FileAttributes]::Hidden)
        $vi = $it.VersionInfo
        $i.Empresa = "$($vi.CompanyName)".Trim(); $i.Produto = "$($vi.ProductName)".Trim()
        $i.Descricao = "$($vi.FileDescription)".Trim(); $i.NomeOriginal = "$($vi.OriginalFilename)".Trim()
        $s = Get-AuthenticodeSignature -LiteralPath $p
        $i.Assinatura = "$($s.Status)"
        if ($s.SignerCertificate) { $i.Assinante = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
        $i.MicrosoftAssinado = ($s.Status -eq 'Valid' -and $i.Assinante -match '(?i)microsoft')
        # Indicadores estruturais do Neshta, Mofksys e Synaptics (le no maximo 64 MB)
        if ($it.Length -gt 1024 -and $it.Length -lt 64MB -and $p -match '(?i)\.(exe|scr|dll|com)$') {
            try {
                $bytes = [IO.File]::ReadAllBytes($p)
                $txt = $latin1.GetString($bytes)
                if ((Get-FimSecoes $bytes) -eq 41472 -and $txt.IndexOf('Neshta', 0, [Math]::Min(41472, $txt.Length), [StringComparison]::Ordinal) -ge 0) { $i.Familia = 'Neshta' }
                elseif ($txt.IndexOf($padraoMofVb, [StringComparison]::Ordinal) -ge 0 -and $txt.IndexOf($padraoMofTj, [StringComparison]::Ordinal) -ge 0) { $i.Familia = 'Mofksys' }
                elseif ($txt.IndexOf($padraoSynRes, [StringComparison]::Ordinal) -ge 0 -and $txt.IndexOf($padraoSynVer, [StringComparison]::Ordinal) -ge 0) { $i.Familia = 'Synaptics' }
            } catch { }
        }
    }
    $textoAuto = "$p $($i.Empresa) $($i.Produto) $($i.Descricao) $($i.Assinante)"
    $i.Automotivo = (Test-CaminhoAutomotivo $p) -or ($textoAuto -match $RegexAutomotivo)
    $o = [pscustomobject]$i
    $cacheArq[$k] = $o
    return $o
}

function Get-Hash([object]$info) {
    if ($info -and $info.Existe -and -not $info.SHA256 -and $info.Tamanho -lt 300MB) {
        $info.SHA256 = (Get-FileHash -LiteralPath $info.Caminho -Algorithm SHA256).Hash
    }
}

function New-Avaliacao { @{ Pontos = 0; Motivos = (New-Object System.Collections.Generic.List[string]) } }
function Add-Sinal($av, [int]$pts, [string]$txt) { $av.Pontos += $pts; $av.Motivos.Add("$txt (+$pts)") }

# Sinais ligados ao arquivo em si. $Ativo = o arquivo esta em execucao ou configurado para iniciar
# sozinho (pesa mais); arquivos apenas parados no disco recebem pesos menores para sinais fracos.
function Add-SinaisArquivo($av, $info, [bool]$Ativo = $true) {
    if (-not $info) { return }
    if (-not $info.Existe) { return }
    if ($info.Familia) { Add-Sinal $av 10 "INFECTADO pelo $($info.Familia) - recuperar com o AntiSynaptics" }
    switch ($info.Assinatura) {
        'HashMismatch' { Add-Sinal $av 5 'assinatura digital ADULTERADA (arquivo modificado depois de assinado)' }
        'NotSigned' { Add-Sinal $av $(if ($Ativo) { 2 } else { 1 }) 'sem assinatura digital' }
        'UnknownError' { Add-Sinal $av 1 'assinatura nao verificavel' }
        'NotTrusted' { Add-Sinal $av 2 'assinatura de origem nao confiavel' }
    }
    $loc = Get-LocalUsuario $info.Caminho
    $verbo = if ($Ativo) { 'executa a partir de' } else { 'esta em' }
    if ($loc -eq 'Temp' -or $loc -eq 'Lixeira') { Add-Sinal $av $(if ($Ativo) { 3 } else { 1 }) "$verbo $loc" }
    elseif ($loc -and -not $info.MicrosoftAssinado -and $Ativo) { Add-Sinal $av 1 "$verbo $loc" }
    $nomeArq = [IO.Path]::GetFileNameWithoutExtension($info.Caminho)
    if ($nomeArq -match $NomesImitacao -and $info.Caminho -match '(?i)\.(exe|scr|com|pif)$' -and -not $info.MicrosoftAssinado) {
        if ($info.Assinatura -ne 'Valid') {
            Add-Sinal $av 6 "nome generico imitando o Windows ($([IO.Path]::GetFileName($info.Caminho))) e sem assinatura valida"
        } elseif ($nomeArq -match $NomesImitacaoForte) {
            Add-Sinal $av 3 "nome imitando o Windows ($([IO.Path]::GetFileName($info.Caminho))) assinado por '$($info.Assinante)', nao pela Microsoft"
        }
    }
    if ($info.Oculto) { Add-Sinal $av 2 'arquivo oculto' }
    if ($info.Caminho -match '(?i)\\programdata\\synaptics\\|\\\._cache_|\\~\$cache1') { Add-Sinal $av 10 'arquivo do virus Synaptics' }
    if ($info.Caminho -match '(?i)\\windows\\resources\\.*\.exe$') { Add-Sinal $av 8 'executavel em Windows\Resources (Mofksys)' }
    $nome = [IO.Path]::GetFileNameWithoutExtension($info.Caminho)
    $dir = [IO.Path]::GetDirectoryName($info.Caminho)
    if ($nome -match "^($NomesSistema)$" -and $dir -notmatch '(?i)^[a-z]:\\windows(\\system32|\\syswow64|\\winsxs|\\servicing|\\systemapps|\\immersivecontrolpanel)?(\\|$)') {
        Add-Sinal $av 6 "nome de arquivo do Windows fora da pasta do sistema ($nome)"
    }
    if ($info.Caminho -match '(?i)\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|mp4)\.(exe|scr|com|bat|cmd)$') { Add-Sinal $av 5 'extensao dupla' }
    if ($Ativo -and $loc -and $info.Criado -and $info.Criado -gt (Get-Date).AddDays(-$DiasRecentes) -and -not $info.MicrosoftAssinado) {
        Add-Sinal $av 1 ("criado recentemente ({0:dd/MM/yyyy})" -f $info.Criado)
    }
}

function Get-Risco([int]$p) {
    if ($p -ge 8) { return 'ALTO' }
    if ($p -ge 4) { return 'MEDIO' }
    if ($p -ge 1) { return 'BAIXO' }
    return 'OK'
}

function Get-Recomendacao([string]$risco, [bool]$auto, [string]$familia) {
    if ($familia) { return 'INFECTADO: usar o AntiSynaptics (recupera o original, NAO apagar)' }
    if ($auto) {
        if ($risco -eq 'ALTO' -or $risco -eq 'MEDIO') { return 'PRESERVAR - ferramenta automotiva; conferir manualmente (hash/origem)' }
        return 'PRESERVAR - ferramenta automotiva'
    }
    switch ($risco) {
        'ALTO' { return 'INVESTIGAR com prioridade' }
        'MEDIO' { return 'INVESTIGAR' }
        'BAIXO' { return 'observar' }
        default { return '' }
    }
}

function Test-IpPublico([string]$ip) {
    if (-not $ip) { return $false }
    if ($ip -match '^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|::$|fe80:|fc|fd|0:0:0:0)') { return $false }
    if ($ip -eq '0.0.0.0' -or $ip -eq '::') { return $false }
    return $true
}

function Export-Tabela($dados, [string]$nome) {
    $arq = Join-Path $PastaSaida $nome
    if ($dados) { $dados | Export-Csv -LiteralPath $arq -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
    else { 'sem registros' | Set-Content -LiteralPath $arq -Encoding UTF8 }
}

Write-Host '=====================================================================' -ForegroundColor Cyan
Write-Host " Triagem de seguranca $VersaoTriagem - SOMENTE LEITURA (nada e alterado)" -ForegroundColor Cyan
Write-Host " Computador: $env:COMPUTERNAME   Administrador: $ehAdmin" -ForegroundColor Cyan
Write-Host '=====================================================================' -ForegroundColor Cyan
if (-not $ehAdmin) { Write-Host 'AVISO: sem administrador varias informacoes ficam ocultas. Use o Executar-Triagem.cmd.' -ForegroundColor Yellow }

# ============================================================================
# 1. Ferramentas automotivas instaladas (para PRESERVAR)
# ============================================================================
Write-Etapa '1/11 Identificando ferramentas automotivas instaladas...'
$ferramentas = New-Object System.Collections.Generic.List[object]
$chavesUninstall = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
$instalados = foreach ($k in $chavesUninstall) { Get-ItemProperty $k | Where-Object DisplayName }
foreach ($a in $instalados) {
    $txt = "$($a.DisplayName) $($a.Publisher) $($a.InstallLocation)"
    if ($txt -notmatch $RegexAutomotivo) { continue }
    $dir = "$($a.InstallLocation)".Trim('"', ' ')
    if (-not $dir -and $a.DisplayIcon) { $dir = Split-Path (Get-CaminhoDoComando $a.DisplayIcon) -Parent }
    if ($dir -and (Test-Path -LiteralPath $dir)) { $DirsAutomotivos.Add($dir.TrimEnd('\') + '\') }
    $ferramentas.Add([pscustomobject]@{ Origem = 'Programa instalado'; Nome = $a.DisplayName; Fabricante = $a.Publisher; Versao = $a.DisplayVersion; Pasta = $dir })
}
# Interfaces J2534 (PassThru) registradas
foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\PassThruSupport.04.04\*', 'HKLM:\SOFTWARE\PassThruSupport.04.04\*', 'HKLM:\SOFTWARE\WOW6432Node\PassThruSupport.05.00\*') {
    foreach ($j in (Get-ItemProperty $k)) {
        $dll = "$($j.FunctionLibrary)"
        $dir = if ($dll) { Split-Path $dll -Parent } else { '' }
        if ($dir -and (Test-Path -LiteralPath $dir)) { $DirsAutomotivos.Add($dir.TrimEnd('\') + '\') }
        $ferramentas.Add([pscustomobject]@{ Origem = 'Interface J2534'; Nome = $j.Name; Fabricante = $j.Vendor; Versao = ''; Pasta = $dll })
    }
}
# Pastas tipicas do ramo na raiz dos discos e em Program Files
$raizes = @('C:\', "$env:ProgramFiles\", "${env:ProgramFiles(x86)}\", "$env:ProgramData\")
foreach ($r in $raizes) {
    Get-ChildItem -LiteralPath $r -Directory -Force | Where-Object { $_.Name -match $RegexAutomotivo } | ForEach-Object {
        $DirsAutomotivos.Add($_.FullName.TrimEnd('\') + '\')
        $ferramentas.Add([pscustomobject]@{ Origem = 'Pasta'; Nome = $_.Name; Fabricante = ''; Versao = ''; Pasta = $_.FullName })
    }
}
# Dispositivos e drivers de interfaces (USB/serial)
$dispositivos = Get-CimInstance Win32_PnPEntity | Where-Object { "$($_.Name) $($_.Manufacturer) $($_.Service)" -match $RegexAutomotivo } |
    Select-Object Name, Manufacturer, Service, Status, PNPClass, DeviceID
foreach ($d in $dispositivos) {
    $ferramentas.Add([pscustomobject]@{ Origem = 'Dispositivo/driver'; Nome = $d.Name; Fabricante = $d.Manufacturer; Versao = $d.Status; Pasta = $d.Service })
}
$unicos = @($DirsAutomotivos | Sort-Object -Unique)
$DirsAutomotivos.Clear()
foreach ($d in $unicos) { $DirsAutomotivos.Add($d) }
Export-Tabela $ferramentas 'ferramentas_automotivas.csv'
Write-Host "    $($ferramentas.Count) itens automotivos encontrados (serao marcados como PRESERVAR)"

# ============================================================================
# 2. Desempenho: CPU, RAM e disco (amostragem)
# ============================================================================
Write-Etapa "2/11 Medindo CPU, RAM e disco por $SegundosAmostragem segundos (use o PC normalmente)..."
$intervalo = 5
$nAmostras = [Math]::Max(2, [int][Math]::Ceiling($SegundosAmostragem / $intervalo))
$medProc = @{}
$medSis = New-Object System.Collections.Generic.List[object]
for ($a = 1; $a -le $nAmostras; $a++) {
    Write-Progress -Activity 'Medindo desempenho' -Status "amostra $a de $nAmostras" -PercentComplete ($a * 100 / $nAmostras)
    $cpu = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
    $os = Get-CimInstance Win32_OperatingSystem
    $dsk = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
    $medSis.Add([pscustomobject]@{
        Hora = (Get-Date).ToString('HH:mm:ss'); CPU_pct = [int]$cpu
        RAM_usada_pct = [Math]::Round(100 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100), 1)
        Disco_ocupado_pct = [Math]::Min(100, [int]$dsk.PercentDiskTime); Disco_fila = $dsk.CurrentDiskQueueLength
        Disco_leitura_MBs = [Math]::Round($dsk.DiskReadBytesPersec / 1MB, 2); Disco_escrita_MBs = [Math]::Round($dsk.DiskWriteBytesPersec / 1MB, 2)
    })
    foreach ($pp in (Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' })) {
        $id = [int]$pp.IDProcess
        if (-not $medProc.ContainsKey($id)) { $medProc[$id] = @{ Cpu = 0.0; CpuMax = 0.0; IO = 0.0; IOMax = 0.0; Ram = 0; N = 0 } }
        $m = $medProc[$id]
        $c = [double]$pp.PercentProcessorTime / $nucleos
        $m.Cpu += $c; if ($c -gt $m.CpuMax) { $m.CpuMax = $c }
        $io = [double]$pp.IODataBytesPersec
        $m.IO += $io; if ($io -gt $m.IOMax) { $m.IOMax = $io }
        $m.Ram = [Math]::Max($m.Ram, [double]$pp.WorkingSetPrivate)
        $m.N++
    }
    if ($a -lt $nAmostras) { Start-Sleep -Seconds $intervalo }
}
Write-Progress -Activity 'Medindo desempenho' -Completed
Export-Tabela $medSis 'desempenho_sistema.csv'

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpuInfo = Get-CimInstance Win32_Processor | Select-Object -First 1
$volumes = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    [pscustomobject]@{ Unidade = $_.DeviceID; Nome = $_.VolumeName; Total_GB = [Math]::Round($_.Size / 1GB, 1)
        Livre_GB = [Math]::Round($_.FreeSpace / 1GB, 1); Livre_pct = [Math]::Round([double]$_.FreeSpace / [Math]::Max(1.0, [double]$_.Size) * 100, 1) }
}
$discosFisicos = Get-PhysicalDisk | Select-Object FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus, @{n = 'Tamanho_GB'; e = { [Math]::Round($_.Size / 1GB, 0) } }
$confiab = Get-PhysicalDisk | Get-StorageReliabilityCounter | Select-Object DeviceId, Temperature, Wear, ReadErrorsTotal, WriteErrorsTotal, PowerOnHours

# ============================================================================
# 3. Processos em execucao
# ============================================================================
Write-Etapa '3/11 Analisando processos em execucao...'
$conexoes = Get-NetTCPConnection
$procs = Get-CimInstance Win32_Process
$porPid = @{}; foreach ($p in $procs) { $porPid[[int]$p.ProcessId] = $p }
$listaProc = New-Object System.Collections.Generic.List[object]
$n = 0
foreach ($p in $procs) {
    $n++
    Write-Progress -Activity 'Analisando processos' -Status $p.Name -PercentComplete ($n * 100 / $procs.Count)
    $id = [int]$p.ProcessId
    if ($id -le 4) { continue }
    $av = New-Avaliacao
    $exe = $p.ExecutablePath
    $info = Get-InfoArquivo $exe
    Add-SinaisArquivo $av $info
    $pai = $porPid[[int]$p.ParentProcessId]
    $nomePai = if ($pai) { $pai.Name } else { '(encerrado)' }
    if (-not $exe -and $ehAdmin -and $p.Name -notmatch '^(System|Registry|Memory Compression|Secure System|smss\.exe|csrss\.exe|wininit\.exe|services\.exe|lsass\.exe|LsaIso\.exe|MsMpEng\.exe|NisSrv\.exe|vmmem.*|MpDefenderCoreService\.exe)$') {
        Add-Sinal $av 1 'caminho do executavel inacessivel'
    }
    if ($p.CommandLine -and $p.CommandLine -match $RegexComandoSuspeito) {
        Add-Sinal $av 4 ("linha de comando suspeita: '{0}'" -f $Matches[0].Substring(0, [Math]::Min(50, $Matches[0].Length)))
    }
    if ($pai -and $pai.Name -match $PaisesOfficeBrowser -and $p.Name -match $FilhosShell) { Add-Sinal $av 4 "aberto por $($pai.Name) (Office/navegador abrindo shell)" }
    if ($p.Name -match '^svchost\.exe$' -and $pai -and $pai.Name -ne 'services.exe') { Add-Sinal $av 5 "svchost.exe com pai incomum ($($pai.Name))" }
    if ($p.Name -match '^\._cache_') { Add-Sinal $av 10 'processo ._cache_ (Synaptics)' }

    $minhas = @($conexoes | Where-Object OwningProcess -eq $id)
    $externas = @($minhas | Where-Object { $_.State -eq 'Established' -and (Test-IpPublico $_.RemoteAddress) })
    $escuta = @($minhas | Where-Object State -eq 'Listen')
    $portasExt = @($externas | ForEach-Object { $_.RemotePort } | Sort-Object -Unique)
    if ($externas.Count -gt 0 -and $info -and $info.Assinatura -ne 'Valid') { Add-Sinal $av 2 "sem assinatura valida e conectado a $($externas.Count) endereco(s) externo(s)" }
    if (@($portasExt | Where-Object { $PortasMineracao -contains $_ }).Count -gt 0) { Add-Sinal $av 5 "conexao em porta tipica de mineracao/RAT ($($portasExt -join ','))" }
    if ($escuta.Count -gt 0 -and $info -and $info.Assinatura -ne 'Valid' -and @($escuta | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1)' }).Count -gt 0) {
        Add-Sinal $av 2 "porta aberta para a rede sem assinatura valida ($(($escuta.LocalPort | Sort-Object -Unique) -join ','))"
    }

    $m = $medProc[$id]
    $cpuMed = if ($m -and $m.N) { [Math]::Round($m.Cpu / $m.N, 1) } else { 0 }
    $cpuMax = if ($m) { [Math]::Round($m.CpuMax, 1) } else { 0 }
    $ioMed = if ($m -and $m.N) { [Math]::Round($m.IO / $m.N / 1MB, 2) } else { 0 }
    $ramMB = if ($m) { [Math]::Round($m.Ram / 1MB, 0) } else { [Math]::Round($p.WorkingSetSize / 1MB, 0) }
    if ($cpuMed -ge 25 -and $info -and $info.Assinatura -ne 'Valid') { Add-Sinal $av 3 "CPU alta constante ($cpuMed% medio) sem assinatura valida" }

    $risco = Get-Risco $av.Pontos
    $auto = $info -and $info.Automotivo
    if ($av.Pontos -ge 4 -or $auto) { Get-Hash $info }
    $dono = ''
    $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
    if ($o -and $o.User) { $dono = "$($o.Domain)\$($o.User)" }
    $listaProc.Add([pscustomobject]@{
        Risco = $risco; Pontos = $av.Pontos; Recomendacao = (Get-Recomendacao $risco $auto $(if ($info) { $info.Familia } else { '' }))
        Automotivo = [bool]$auto; PID = $id; Nome = $p.Name; Caminho = $exe; Motivos = ($av.Motivos -join '; ')
        CPU_medio_pct = $cpuMed; CPU_max_pct = $cpuMax; RAM_MB = $ramMB; IO_medio_MBs = $ioMed
        Conexoes_externas = $externas.Count; Destinos = (($externas | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Sort-Object -Unique) -join ' ')
        Portas_escuta = (($escuta.LocalPort | Sort-Object -Unique) -join ',')
        Assinatura = $(if ($info) { $info.Assinatura }); Assinante = $(if ($info) { $info.Assinante }); Empresa = $(if ($info) { $info.Empresa })
        Produto = $(if ($info) { $info.Produto }); Descricao = $(if ($info) { $info.Descricao }); NomeOriginal = $(if ($info) { $info.NomeOriginal })
        Pai = "$nomePai ($($p.ParentProcessId))"; Usuario = $dono; Iniciado = $p.CreationDate; LinhaComando = $p.CommandLine
        Criado = $(if ($info) { $info.Criado }); SHA256 = $(if ($info) { $info.SHA256 })
    })
}
Write-Progress -Activity 'Analisando processos' -Completed
$listaProc = $listaProc | Sort-Object Pontos, CPU_medio_pct -Descending
Export-Tabela $listaProc 'processos.csv'

# ============================================================================
# 4. Inicializacao automatica (Run, Startup, Winlogon, IFEO, AppInit, WMI)
# ============================================================================
Write-Etapa '4/11 Verificando inicializacao automatica...'
$persist = New-Object System.Collections.Generic.List[object]
function Add-Persistencia([string]$tipo, [string]$local, [string]$nome, [string]$comando, [int]$extra = 0, [string]$motivoExtra = '') {
    $alvo = Get-CaminhoDoComando $comando
    $info = Get-InfoArquivo $alvo
    $av = New-Avaliacao
    if ($extra) { Add-Sinal $av $extra $motivoExtra }
    if ($info -and $info.Existe) { Add-SinaisArquivo $av $info }
    elseif ($alvo) { Add-Sinal $av 1 'arquivo de destino nao existe (entrada orfa)' }
    if ($comando -match $RegexComandoSuspeito) { Add-Sinal $av 4 'comando suspeito' }
    # O virus usa o nome do driver OFICIAL do touchpad (C:\Program Files\Synaptics\SynTP):
    # so conta se o destino nao for um programa assinado fora das pastas do virus.
    $driverOficial = $info -and $info.Existe -and $info.Assinatura -eq 'Valid' -and $alvo -notmatch '(?i)\\programdata\\synaptics\\'
    if ($nome -match '(?i)synaptics pointing device driver' -and -not $driverOficial) { Add-Sinal $av 10 'entrada do virus Synaptics' }
    $auto = ($info -and $info.Automotivo) -or ("$nome $comando" -match $RegexAutomotivo)
    if ($av.Pontos -ge 4 -or $auto) { Get-Hash $info }
    $risco = Get-Risco $av.Pontos
    $persist.Add([pscustomobject]@{
        Risco = $risco; Pontos = $av.Pontos; Recomendacao = (Get-Recomendacao $risco $auto $(if ($info) { $info.Familia } else { '' }))
        Automotivo = [bool]$auto; Tipo = $tipo; Local = $local; Nome = $nome; Comando = $comando; Alvo = $alvo
        Motivos = ($av.Motivos -join '; '); Assinatura = $(if ($info) { $info.Assinatura }); Assinante = $(if ($info) { $info.Assinante })
        Empresa = $(if ($info) { $info.Empresa }); SHA256 = $(if ($info) { $info.SHA256 })
    })
}
$chavesRun = 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows NT\CurrentVersion\Windows'
$raizesReg = @('Registry::HKEY_LOCAL_MACHINE') + @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($rz in $raizesReg) {
    foreach ($ch in $chavesRun) {
        $k = Get-Item -LiteralPath "$rz\$ch"
        if (-not $k) { continue }
        foreach ($v in $k.GetValueNames()) {
            if ($ch -like '*\Windows' -and $v -notin @('Load', 'Run')) { continue }
            $val = "$($k.GetValue($v))"
            if (-not $val) { continue }
            Add-Persistencia 'Registro Run' "$($rz -replace '^Registry::','')\$ch" $v $val
        }
    }
}
# Pastas Inicializar
$startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
Get-ChildItem 'C:\Users' -Directory | ForEach-Object { $startups += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
$shell = New-Object -ComObject WScript.Shell
foreach ($s in $startups) {
    Get-ChildItem -LiteralPath $s -Force -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
        $cmd = $_.FullName
        if ($_.Extension -eq '.lnk') { $l = $shell.CreateShortcut($_.FullName); $cmd = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments).Trim() }
        Add-Persistencia 'Pasta Inicializar' $s $_.Name $cmd
    }
}
# Associacao dos .exe (o Neshta a sequestra para que todo programa aberto passe por ele)
$chavesExe = @('HKLM:\SOFTWARE\Classes\exefile\shell\open\command', 'HKLM:\SOFTWARE\WOW6432Node\Classes\exefile\shell\open\command')
foreach ($rz in $raizesReg) { if ($rz -like '*HKEY_USERS*') { $chavesExe += "$rz\Software\Classes\exefile\shell\open\command" } }
foreach ($k in $chavesExe) {
    $v = (Get-ItemProperty -Path $k -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    if ($v -and $v.Trim() -ne '"%1" %*') { Add-Persistencia 'Associacao .exe' $k '(padrao)' $v 8 'associacao dos .exe sequestrada (todo programa aberto passa por outro executavel)' }
}
# Executaveis .com na pasta do Windows (o Neshta se instala como svchost.com)
Get-ChildItem -LiteralPath $windir -Filter '*.com' -File -Force | ForEach-Object { Add-Persistencia 'Arquivo .com no Windows' $windir $_.Name $_.FullName 3 'executavel .com na pasta do Windows' }
foreach ($x in "$windir\directx.sys") { if (Test-Path -LiteralPath $x) { Add-Persistencia 'Arquivo do Neshta' $windir 'directx.sys' $x 6 'arquivo criado pelo Neshta' } }

# Winlogon, IFEO, AppInit_DLLs
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -notmatch '^\s*explorer\.exe\s*$') { Add-Persistencia 'Winlogon' 'Winlogon\Shell' 'Shell' $wl.Shell 6 'Shell do Windows alterado' }
if ($wl.Userinit -and $wl.Userinit -notmatch '(?i)^\s*c:\\windows\\system32\\userinit\.exe,?\s*$') { Add-Persistencia 'Winlogon' 'Winlogon\Userinit' 'Userinit' $wl.Userinit 6 'Userinit alterado' }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $d = (Get-ItemProperty $_.PSPath).Debugger
    if ($d) { Add-Persistencia 'IFEO Debugger' $_.PSChildName $_.PSChildName $d 5 'programa sequestrado por Debugger (IFEO)' }
}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $ai = Get-ItemProperty $k
    if ($ai.AppInit_DLLs -and $ai.LoadAppInit_DLLs -eq 1) { Add-Persistencia 'AppInit_DLLs' $k 'AppInit_DLLs' $ai.AppInit_DLLs 5 'DLL carregada em todos os programas' }
}
# Assinaturas de eventos WMI (persistencia "sem arquivo")
$wmiFiltros = Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
$wmiConsum = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer) + @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer)
foreach ($c in $wmiConsum) {
    if (-not $c) { continue }
    if ($c.Name -eq 'SCM Event Log Consumer') { continue }
    $cmd = if ($c.CommandLineTemplate) { $c.CommandLineTemplate } elseif ($c.ExecutablePath) { $c.ExecutablePath } else { "script: $($c.ScriptingEngine) $($c.ScriptFileName) $("$($c.ScriptText)".Substring(0, [Math]::Min(200, "$($c.ScriptText)".Length)))" }
    Add-Persistencia 'WMI Consumer' 'root\subscription' $c.Name $cmd 6 'persistencia via eventos WMI'
}
$wmiFiltrosLista = $wmiFiltros | Where-Object Name -ne 'SCM Event Log Filter' | Select-Object Name, Query

# ============================================================================
# 5. Tarefas agendadas
# ============================================================================
Write-Etapa '5/11 Verificando tarefas agendadas...'
foreach ($t in (Get-ScheduledTask)) {
    foreach ($a in $t.Actions) {
        if (-not $a.Execute) { continue }
        $cmd = ('"{0}" {1}' -f $a.Execute.Trim('"'), $a.Arguments).Trim()
        $alvo = Get-CaminhoDoComando $cmd
        $info = Get-InfoArquivo $alvo
        # tarefas da Microsoft assinadas pela Microsoft nao interessam
        if ($info -and $info.MicrosoftAssinado -and "$($a.Arguments)" -notmatch $RegexComandoSuspeito) { continue }
        if ($alvo -match '(?i)\\(rundll32|cmd|powershell|wscript|cscript|mshta|regsvr32)\.exe$') {
            $extra = 0; $mot = ''
            if ($t.TaskPath -notlike '\Microsoft\*') { $extra = 1; $mot = 'tarefa nao-Microsoft executando interpretador/shell' }
            Add-Persistencia 'Tarefa agendada' "$($t.TaskPath)$($t.TaskName) [$($t.State)]" $t.TaskName $cmd $extra $mot
            continue
        }
        $extra = 0; $mot = ''
        if ($t.TaskPath -like '\Microsoft\*' -and $info -and $info.Existe -and -not $info.MicrosoftAssinado) { $extra = 3; $mot = 'tarefa em \Microsoft\ com programa nao-Microsoft' }
        elseif ($t.TaskPath -like '\Microsoft\*' -and $info -and -not $info.Existe) { continue } # tarefa do Windows apontando para recurso ausente
        Add-Persistencia 'Tarefa agendada' "$($t.TaskPath)$($t.TaskName) [$($t.State)]" $t.TaskName $cmd $extra $mot
    }
}
$persist = $persist | Sort-Object Pontos -Descending
Export-Tabela $persist 'inicializacao_automatica.csv'
Export-Tabela $wmiFiltrosLista 'wmi_filtros.csv'

# ============================================================================
# 6. Servicos e drivers nao-Microsoft
# ============================================================================
Write-Etapa '6/11 Verificando servicos e drivers...'
$servicos = New-Object System.Collections.Generic.List[object]
foreach ($s in (Get-CimInstance Win32_Service)) {
    $alvo = Get-CaminhoDoComando $s.PathName
    $dll = ''
    if ($alvo -match '(?i)\\svchost\.exe$') {
        $dll = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters").ServiceDll
        if (-not $dll) { $dll = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)").ServiceDll }
        if ($dll) { $alvo = [Environment]::ExpandEnvironmentVariables($dll) }
    }
    $info = Get-InfoArquivo $alvo
    if ($info -and $info.MicrosoftAssinado) { continue }
    $av = New-Avaliacao
    if ($info -and $info.Existe) { Add-SinaisArquivo $av $info } elseif ($alvo) { Add-Sinal $av 1 'arquivo do servico nao existe' }
    if ($s.PathName -match $RegexComandoSuspeito) { Add-Sinal $av 4 'comando suspeito' }
    $auto = ($info -and $info.Automotivo) -or ("$($s.Name) $($s.DisplayName)" -match $RegexAutomotivo)
    if ($av.Pontos -ge 4 -or $auto) { Get-Hash $info }
    $risco = Get-Risco $av.Pontos
    $servicos.Add([pscustomobject]@{
        Risco = $risco; Pontos = $av.Pontos; Recomendacao = (Get-Recomendacao $risco $auto $(if ($info) { $info.Familia } else { '' })); Automotivo = [bool]$auto
        Nome = $s.Name; Exibicao = $s.DisplayName; Estado = $s.State; Inicio = $s.StartMode; Conta = $s.StartName
        Comando = $s.PathName; Arquivo = $alvo; Motivos = ($av.Motivos -join '; ')
        Assinatura = $(if ($info) { $info.Assinatura }); Assinante = $(if ($info) { $info.Assinante }); Empresa = $(if ($info) { $info.Empresa }); SHA256 = $(if ($info) { $info.SHA256 })
    })
}
$servicos = $servicos | Sort-Object Pontos -Descending
Export-Tabela $servicos 'servicos.csv'

$drivers = New-Object System.Collections.Generic.List[object]
foreach ($d in (Get-CimInstance Win32_SystemDriver)) {
    $alvo = Get-CaminhoDoComando $d.PathName
    $info = Get-InfoArquivo $alvo
    if ($info -and $info.MicrosoftAssinado) { continue }
    $av = New-Avaliacao
    $auto = ($info -and $info.Automotivo) -or ("$($d.Name) $($d.DisplayName)" -match $RegexAutomotivo)
    if ($info -and $info.Existe) {
        if ($info.Assinatura -eq 'NotSigned') { Add-Sinal $av 4 'driver de kernel SEM assinatura' }
        elseif ($info.Assinatura -eq 'HashMismatch') { Add-Sinal $av 6 'driver com assinatura ADULTERADA' }
        elseif ($info.Assinatura -ne 'Valid') { Add-Sinal $av 2 "assinatura do driver: $($info.Assinatura)" }
        $loc = Get-LocalUsuario $alvo
        if ($loc) { Add-Sinal $av 4 "driver carregado a partir de $loc" }
    } elseif ($alvo -and $d.State -eq 'Running') { Add-Sinal $av 3 'driver em execucao sem arquivo encontrado' }
    if ($av.Pontos -ge 4 -or $auto) { Get-Hash $info }
    $risco = Get-Risco $av.Pontos
    $drivers.Add([pscustomobject]@{
        Risco = $risco; Pontos = $av.Pontos; Recomendacao = (Get-Recomendacao $risco $auto ''); Automotivo = [bool]$auto
        Nome = $d.Name; Exibicao = $d.DisplayName; Estado = $d.State; Inicio = $d.StartMode; Arquivo = $alvo; Motivos = ($av.Motivos -join '; ')
        Assinatura = $(if ($info) { $info.Assinatura }); Assinante = $(if ($info) { $info.Assinante }); Empresa = $(if ($info) { $info.Empresa }); SHA256 = $(if ($info) { $info.SHA256 })
    })
}
$drivers = $drivers | Sort-Object Pontos -Descending
Export-Tabela $drivers 'drivers.csv'

# ============================================================================
# 7. Rede
# ============================================================================
Write-Etapa '7/11 Verificando conexoes de rede, DNS, hosts e proxy...'
$rede = foreach ($c in $conexoes) {
    $pr = $porPid[[int]$c.OwningProcess]
    [pscustomobject]@{ Estado = "$($c.State)"; Local = "$($c.LocalAddress):$($c.LocalPort)"; Remoto = "$($c.RemoteAddress):$($c.RemotePort)"
        Externo = (Test-IpPublico $c.RemoteAddress); PID = $c.OwningProcess; Processo = $(if ($pr) { $pr.Name }); Caminho = $(if ($pr) { $pr.ExecutablePath }) }
}
Export-Tabela ($rede | Sort-Object Externo, Processo -Descending) 'rede_tcp.csv'
$dns = Get-DnsClientCache | Select-Object Entry, Name, Data, Type, TimeToLive
$dnsIoc = @($dns | Where-Object { "$($_.Entry) $($_.Data)" -match $RegexIOC -or "$($_.Entry) $($_.Data)" -match $RegexIOCFraco })
Export-Tabela $dns 'dns_cache.csv'
$hosts = Get-Content "$windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[^#\s]' }
$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer, AutoConfigURL
$winhttp = (netsh winhttp show proxy) -join ' '

# ============================================================================
# 8. Windows Defender
# ============================================================================
Write-Etapa '8/11 Verificando o Windows Defender...'
$mpStatus = Get-MpComputerStatus
$mpPref = Get-MpPreference
$ameacas = @{}; foreach ($t in (Get-MpThreat)) { $ameacas[[string]$t.ThreatID] = $t.ThreatName }
$deteccoes = Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | ForEach-Object {
    [pscustomobject]@{ Data = $_.InitialDetectionTime; Ameaca = $ameacas[[string]$_.ThreatID]; Acao_ok = $_.ActionSuccess
        Recursos = ($_.Resources -join ' | '); Automotivo = (($_.Resources -join ' ') -match $RegexAutomotivo) }
}
Export-Tabela $deteccoes 'defender_deteccoes.csv'

# ============================================================================
# 9. Arquivos executaveis/scripts recentes em pastas de usuario
# ============================================================================
Write-Etapa "9/11 Procurando executaveis e scripts novos (ultimos $DiasRecentes dias) em pastas de usuario..."
$limite = (Get-Date).AddDays(-$DiasRecentes)
$extsVarredura = '.exe', '.dll', '.scr', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.bat', '.cmd', '.jar', '.pif', '.com'
$pastasVarredura = New-Object System.Collections.Generic.List[object]
Get-ChildItem 'C:\Users' -Directory -Force | Where-Object { $_.Name -notin 'All Users', 'Default User' } | ForEach-Object {
    $u = $_.FullName
    foreach ($sub in 'AppData\Local\Temp', 'AppData\Roaming', 'AppData\Local', 'Downloads', 'Desktop', 'Documents') {
        $pastasVarredura.Add(@{ P = (Join-Path $u $sub); D = 4 })
    }
}
$pastasVarredura.Add(@{ P = $env:ProgramData; D = 3 }); $pastasVarredura.Add(@{ P = "$windir\Temp"; D = 3 })
$recentes = New-Object System.Collections.Generic.List[object]
$jaVistos = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$ativos = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($x in @($listaProc)) { if ($x.Caminho) { [void]$ativos.Add($x.Caminho) } }
foreach ($x in @($persist)) { if ($x.Alvo) { [void]$ativos.Add($x.Alvo) } }
foreach ($pv in $pastasVarredura) {
    if (-not (Test-Path -LiteralPath $pv.P)) { continue }
    Get-ChildItem -LiteralPath $pv.P -Recurse -Depth $pv.D -File -Force |
        Where-Object { $extsVarredura -contains $_.Extension.ToLowerInvariant() -and ($_.LastWriteTime -gt $limite -or $_.CreationTime -gt $limite) } |
        Select-Object -First 1500 | ForEach-Object {
            if ($recentes.Count -ge 3000) { return }
            if (-not $jaVistos.Add($_.FullName)) { return }
            # Nao analisar os proprios scripts desta ferramenta (contem os indicadores como texto)
            if ($_.Name -match '^(Triagem-Seguranca|Diagnostico-Arquivos|Conter-Ameacas|Remover-Updaters|Reparar-Windows)\.ps1$') { return }
            $ehBin = $_.Extension -match '(?i)^\.(exe|dll|scr|com|pif)$'
            $info = if ($ehBin) { Get-InfoArquivo $_.FullName } else { $null }
            if ($ehBin -and $info.MicrosoftAssinado) { return }
            $av = New-Avaliacao
            if ($info) { Add-SinaisArquivo $av $info $ativos.Contains($_.FullName) }
            else {
                if ($_.Length -lt 2MB) {
                    $conteudo = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue
                    if ($conteudo -match $RegexIOC) { Add-Sinal $av 6 "script com indicador de virus/mineracao ($($Matches[0]))" }
                    if ($conteudo -match $RegexIOCFraco) { Add-Sinal $av 2 "script cita servico usado por virus ($($Matches[0]))" }
                    if ($conteudo -match $RegexComandoSuspeito) {
                        $loc = Get-LocalUsuario $_.FullName
                        Add-Sinal $av $(if ($loc -eq 'Temp' -or $loc -eq 'Lixeira') { 3 } else { 2 }) "script com download/execucao oculta ($($Matches[0].Substring(0, [Math]::Min(40, $Matches[0].Length))))"
                    }
                }
            }
            $auto = ($info -and $info.Automotivo) -or ($_.FullName -match $RegexAutomotivo) -or (Test-CaminhoAutomotivo $_.FullName)
            if ($av.Pontos -ge 4 -or ($auto -and $ehBin)) { Get-Hash $info }
            $risco = Get-Risco $av.Pontos
            $recentes.Add([pscustomobject]@{
                Risco = $risco; Pontos = $av.Pontos; Recomendacao = (Get-Recomendacao $risco $auto $(if ($info) { $info.Familia } else { '' })); Automotivo = [bool]$auto
                Arquivo = $_.FullName; Tamanho_KB = [Math]::Round($_.Length / 1KB, 0); Criado = $_.CreationTime; Modificado = $_.LastWriteTime
                Motivos = ($av.Motivos -join '; '); Assinatura = $(if ($info) { $info.Assinatura }); Assinante = $(if ($info) { $info.Assinante })
                Empresa = $(if ($info) { $info.Empresa }); SHA256 = $(if ($info) { $info.SHA256 })
            })
        }
}
$recentes = $recentes | Sort-Object Pontos, Modificado -Descending
Export-Tabela $recentes 'arquivos_recentes.csv'

# ============================================================================
# 10. Investigacao detalhada (processos pedidos + todos os de risco ALTO)
# ============================================================================
Write-Etapa '10/11 Investigacao detalhada...'

function Get-InfoPE([string]$p) {
    try {
        $fs = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite'); $b = New-Object byte[] 4096; $n = $fs.Read($b, 0, 4096); $fs.Close()
        if ($n -lt 64 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return 'nao e um executavel PE' }
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ($pe -lt 0 -or $pe + 26 -gt $n) { return 'cabecalho PE fora do esperado' }
        $maq = [BitConverter]::ToUInt16($b, $pe + 4); $nsec = [BitConverter]::ToUInt16($b, $pe + 6)
        $ts = [BitConverter]::ToUInt32($b, $pe + 8); $opt = [BitConverter]::ToUInt16($b, $pe + 20); $mag = [BitConverter]::ToUInt16($b, $pe + 24)
        $arq = switch ($maq) { 0x14c { '32 bits' } 0x8664 { '64 bits' } 0xAA64 { 'ARM64' } default { 'maquina 0x{0:X}' -f $maq } }
        $dd = if ($mag -eq 0x20b) { $pe + 24 + 112 } else { $pe + 24 + 96 }
        $net = ($dd + 120 -le $n) -and ([BitConverter]::ToUInt32($b, $dd + 112) -ne 0)
        $secs = @(for ($i = 0; $i -lt $nsec; $i++) { $o = $pe + 24 + $opt + 40 * $i; if ($o + 8 -le $n) { [Text.Encoding]::ASCII.GetString($b, $o, 8).TrimEnd([char]0) } })
        $packer = @($secs | Where-Object { $_ -match '(?i)^(upx\d|\.upx|\.aspack|\.adata|\.themida|\.winlice|\.vmp\d|\.mpress\d|\.petite|\.nsp\d|\.enigma\d|pec2|\.packed)' })
        $txt = "{0}; data de compilacao {1:dd/MM/yyyy HH:mm} (pode ser falsificada); .NET: {2}; secoes: {3}" -f $arq, [DateTimeOffset]::FromUnixTimeSeconds($ts).LocalDateTime, $net, ($secs -join ' ')
        if ($packer.Count) { $txt += " | EMPACOTADO/OFUSCADO ($($packer -join ',')): tecnica comum em virus e em protecao de software" }
        return $txt
    } catch { return "nao foi possivel ler: $($_.Exception.Message)" }
}

function Get-DossieArquivo([string]$p, $S) {
    $info = Get-InfoArquivo $p
    if (-not $info -or -not $info.Existe) { [void]$S.AppendLine("  Arquivo: $p (NAO encontrado ou sem acesso)"); return }
    $it = Get-Item -LiteralPath $p -Force
    Get-Hash $info
    $vi = $it.VersionInfo
    $sig = Get-AuthenticodeSignature -LiteralPath $p
    [void]$S.AppendLine("  Arquivo:        $p")
    [void]$S.AppendLine(("  Tamanho:        {0:N0} bytes" -f $it.Length))
    [void]$S.AppendLine(("  Criado:         {0:dd/MM/yyyy HH:mm:ss}   Modificado: {1:dd/MM/yyyy HH:mm:ss}   Ultimo acesso: {2:dd/MM/yyyy HH:mm:ss}" -f $it.CreationTime, $it.LastWriteTime, $it.LastAccessTime))
    [void]$S.AppendLine("  Atributos:      $($it.Attributes)")
    [void]$S.AppendLine("  Empresa:        $($vi.CompanyName)   Produto: $($vi.ProductName) $($vi.ProductVersion)")
    [void]$S.AppendLine("  Descricao:      $($vi.FileDescription)   Versao: $($vi.FileVersion)")
    [void]$S.AppendLine("  Nome original:  $($vi.OriginalFilename)   Nome interno: $($vi.InternalName)   Copyright: $($vi.LegalCopyright)")
    [void]$S.AppendLine("  Assinatura:     $($sig.Status) - $($sig.StatusMessage)")
    if ($sig.SignerCertificate) {
        [void]$S.AppendLine("  Assinante:      $($sig.SignerCertificate.Subject)")
        [void]$S.AppendLine("  Emissor:        $($sig.SignerCertificate.Issuer)   Validade: $($sig.SignerCertificate.NotBefore) a $($sig.SignerCertificate.NotAfter)")
    }
    [void]$S.AppendLine("  SHA256:         $($info.SHA256)")
    [void]$S.AppendLine("  SHA1:           $((Get-FileHash -LiteralPath $p -Algorithm SHA1).Hash)")
    [void]$S.AppendLine("  MD5:            $((Get-FileHash -LiteralPath $p -Algorithm MD5).Hash)")
    [void]$S.AppendLine("  Estrutura:      $(Get-InfoPE $p)")
    if ($info.Familia) { [void]$S.AppendLine("  >> INFECTADO pelo $($info.Familia): use o AntiSynaptics (recupera o original)") }
    $zona = Get-Content -LiteralPath $p -Stream Zone.Identifier -ErrorAction SilentlyContinue
    if ($zona) { [void]$S.AppendLine("  Origem (baixado da internet): $(($zona | Where-Object { $_ -match '^(ZoneId|ReferrerUrl|HostUrl)=' }) -join ' | ')") }
    else { [void]$S.AppendLine('  Origem: sem marca de download (copiado de outra midia, extraido de zip ou criado por outro programa)') }
    $pf = Get-ChildItem "$windir\Prefetch" -Filter ("{0}-*.pf" -f $it.Name.ToUpperInvariant()) -ErrorAction SilentlyContinue
    foreach ($f in $pf) { [void]$S.AppendLine(("  Prefetch:       {0} (primeira execucao registrada ~{1:dd/MM/yyyy HH:mm}, ultima ~{2:dd/MM/yyyy HH:mm})" -f $f.Name, $f.CreationTime, $f.LastWriteTime)) }
    $av = New-Avaliacao; Add-SinaisArquivo $av $info
    [void]$S.AppendLine("  Sinais:         $(if ($av.Motivos.Count) { $av.Motivos -join '; ' } else { '(nenhum sinal do arquivo em si)' })")
    [void]$S.AppendLine("  Automotivo:     $($info.Automotivo)")
    # Outros arquivos na mesma pasta
    $dir = Split-Path $p -Parent
    [void]$S.AppendLine("  Outros arquivos na pasta $dir :")
    Get-ChildItem -LiteralPath $dir -Force -File | Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object {
        $a = ''
        if ($_.Extension -match '(?i)^\.(exe|dll|scr|sys)$') { $a = " [assinatura: $((Get-InfoArquivo $_.FullName).Assinatura)]" }
        [void]$S.AppendLine(("     {0:dd/MM/yyyy HH:mm}  {1,12:N0}  {2}{3}{4}" -f $_.LastWriteTime, $_.Length, $_.Name, $(if ($_.Attributes -band [IO.FileAttributes]::Hidden) { ' (OCULTO)' } else { '' }), $a))
    }
    # Onde este arquivo esta configurado para iniciar
    $nomeArq = [IO.Path]::GetFileName($p)
    $refs = @(@($persist) + @($servicos) + @($drivers) | Where-Object { "$($_.Alvo) $($_.Comando) $($_.Arquivo)" -like "*$nomeArq*" })
    [void]$S.AppendLine("  Inicializacao automatica que cita '$nomeArq': $(if ($refs.Count) { '' } else { '(nenhuma)' })")
    foreach ($r in $refs) { [void]$S.AppendLine("     $($r.Tipo)$(if ($r.Exibicao) { 'Servico' }) | $($r.Local)$($r.Nome) | $($r.Comando)") }
    $det = @($deteccoes | Where-Object { $_.Recursos -like "*$nomeArq*" })
    if ($det.Count) { foreach ($d in $det) { [void]$S.AppendLine("  Defender ja detectou: $($d.Data) $($d.Ameaca) -> $($d.Recursos)") } }
}

function Get-DossieProcesso($proc, $S) {
    $id = [int]$proc.ProcessId
    $lp = @($listaProc | Where-Object PID -eq $id) | Select-Object -First 1
    [void]$S.AppendLine(('-' * 78))
    [void]$S.AppendLine("PROCESSO: $($proc.Name)  (PID $id)   Risco: $($lp.Risco) ($($lp.Pontos) pontos)   $($lp.Recomendacao)")
    [void]$S.AppendLine(('-' * 78))
    [void]$S.AppendLine("  Motivos:        $($lp.Motivos)")
    [void]$S.AppendLine("  Linha de comando: $($proc.CommandLine)")
    [void]$S.AppendLine("  Usuario:        $($lp.Usuario)   Iniciado em: $($proc.CreationDate)")
    [void]$S.AppendLine("  Uso:            CPU medio $($lp.CPU_medio_pct)% (pico $($lp.CPU_max_pct)%) | RAM $($lp.RAM_MB) MB | IO $($lp.IO_medio_MBs) MB/s")
    # Cadeia de processos pais
    $cadeia = @(); $atual = $proc; $guarda = 0
    while ($atual -and $guarda -lt 10) {
        $pai = $porPid[[int]$atual.ParentProcessId]
        if (-not $pai -or $pai.ProcessId -eq $atual.ProcessId) { $cadeia += "(PID $($atual.ParentProcessId) ja encerrado)"; break }
        $cadeia += "$($pai.Name) (PID $($pai.ProcessId)) $($pai.ExecutablePath)"
        $atual = $pai; $guarda++
    }
    [void]$S.AppendLine("  Iniciado por:   $($cadeia -join '  <-  ')")
    $filhos = @($procs | Where-Object { [int]$_.ParentProcessId -eq $id })
    [void]$S.AppendLine("  Processos filhos: $(if ($filhos.Count) { ($filhos | ForEach-Object { "$($_.Name) (PID $($_.ProcessId))" }) -join ', ' } else { '(nenhum)' })")
    # Rede
    $tcp = @($conexoes | Where-Object OwningProcess -eq $id)
    [void]$S.AppendLine("  Conexoes TCP:   $(if ($tcp.Count) { '' } else { '(nenhuma)' })")
    foreach ($c in $tcp) {
        $nomeRemoto = ''
        if ($c.State -eq 'Established' -and (Test-IpPublico $c.RemoteAddress)) {
            $hit = @($dns | Where-Object Data -eq $c.RemoteAddress | Select-Object -First 2 -ExpandProperty Entry)
            if ($hit.Count) { $nomeRemoto = " ($($hit -join ', '))" }
        }
        [void]$S.AppendLine("     $($c.State)  $($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort)$nomeRemoto")
    }
    $udpP = @(Get-NetUDPEndpoint -OwningProcess $id -ErrorAction SilentlyContinue)
    if ($udpP.Count) { [void]$S.AppendLine("  Portas UDP:     $(($udpP | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')") }
    # DLLs carregadas que nao sao da Microsoft
    try {
        $mods = (Get-Process -Id $id -ErrorAction Stop).Modules | Select-Object -ExpandProperty FileName -Unique
        $naoMs = @($mods | Where-Object { $_ } | ForEach-Object { Get-InfoArquivo $_ } | Where-Object { -not $_.MicrosoftAssinado })
        [void]$S.AppendLine("  DLLs carregadas: $(@($mods).Count) no total; nao-Microsoft: $($naoMs.Count)")
        foreach ($m in ($naoMs | Select-Object -First 60)) { [void]$S.AppendLine("     [$($m.Assinatura)] $($m.Caminho)  $($m.Empresa)") }
    } catch { [void]$S.AppendLine("  DLLs carregadas: sem acesso ($($_.Exception.Message))") }
    if ($proc.ExecutablePath) { Get-DossieArquivo $proc.ExecutablePath $S }
    else { [void]$S.AppendLine('  Caminho do executavel inacessivel (rode como administrador).') }
}

$alvosInv = New-Object System.Collections.Generic.List[object]
$arquivosInv = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($t in $Investigar) {
    if (-not $t) { continue }
    $t = $t.Trim().Trim('"')
    $achou = @()
    if ($t -match '^\d+$') { $achou = @($procs | Where-Object ProcessId -eq ([int]$t)) }
    else {
        $tn = if ($t -match '(?i)\.exe$') { $t } else { "$t.exe" }
        $achou = @($procs | Where-Object { $_.Name -ieq $tn -or ($_.ExecutablePath -and $_.ExecutablePath -like "*$t*") })
    }
    foreach ($a in $achou) { if (-not ($alvosInv | Where-Object ProcessId -eq $a.ProcessId)) { $alvosInv.Add($a) } }
    if (-not $achou.Count -and $t -notmatch '^\d+$') {
        # Nao esta rodando: procurar o arquivo em inicializacao, arquivos recentes e pastas comuns
        $nomeBusca = if ($t -match '\.') { [IO.Path]::GetFileName($t) } else { "$t.exe" }
        foreach ($x in @(@($persist) + @($servicos) + @($recentes))) {
            foreach ($c in $x.Alvo, $x.Arquivo) { if ($c -and [IO.Path]::GetFileName($c) -ieq $nomeBusca) { [void]$arquivosInv.Add($c) } }
        }
        foreach ($raiz in 'C:\Users', $env:ProgramData, "$windir\Temp", 'C:\') {
            $prof = if ($raiz -eq 'C:\') { 0 } else { 6 }
            Get-ChildItem -LiteralPath $raiz -Filter $nomeBusca -Recurse -Depth $prof -File -Force -ErrorAction SilentlyContinue | ForEach-Object { [void]$arquivosInv.Add($_.FullName) }
        }
    }
}
foreach ($x in @($listaProc | Where-Object { $_.Risco -eq 'ALTO' } | Select-Object -First 8)) {
    $p = $porPid[[int]$x.PID]
    if ($p -and -not ($alvosInv | Where-Object ProcessId -eq $p.ProcessId)) { $alvosInv.Add($p) }
}
$Inv = New-Object System.Text.StringBuilder
foreach ($p in $alvosInv) { Get-DossieProcesso $p $Inv; [void]$Inv.AppendLine() }
foreach ($a in $arquivosInv) {
    [void]$Inv.AppendLine(('-' * 78)); [void]$Inv.AppendLine("ARQUIVO (nao esta em execucao agora): $a"); [void]$Inv.AppendLine(('-' * 78))
    Get-DossieArquivo $a $Inv; [void]$Inv.AppendLine()
}
foreach ($t in $Investigar) {
    if ($t -and -not ($alvosInv | Where-Object { $_.Name -ieq $t -or $_.Name -ieq "$t.exe" -or "$($_.ProcessId)" -eq $t }) -and -not ($arquivosInv | Where-Object { $_ -like "*$t*" })) {
        [void]$Inv.AppendLine("'$t': nenhum processo em execucao nem arquivo encontrado com esse nome.")
    }
}
if ($Inv.Length) { [IO.File]::WriteAllText((Join-Path $PastaSaida 'investigacao_detalhada.txt'), $Inv.ToString(), (New-Object Text.UTF8Encoding($true))) }

# ============================================================================
# 11. Resumo
# ============================================================================
Write-Etapa '11/11 Gerando resumo...'
$R = New-Object System.Text.StringBuilder
function L([string]$t = '') { [void]$R.AppendLine($t) }
function Secao([string]$t) { L; L ('=' * 78); L " $t"; L ('=' * 78) }
function Itens($lista, [string[]]$campos, [int]$max = 40) {
    $i = 0
    foreach ($x in $lista) {
        $i++; if ($i -gt $max) { L "   ... e mais $(@($lista).Count - $max) (veja o .csv)"; break }
        $partes = foreach ($c in $campos) { $v = $x.$c; if ("$v" -ne '') { "${c}: $v" } }
        L (" - " + ($partes -join ' | '))
    }
    if ($i -eq 0) { L ' (nenhum)' }
}

L "TRIAGEM DE SEGURANCA $VersaoTriagem - SOMENTE LEITURA (nada foi alterado)"
L "Computador: $env:COMPUTERNAME   Usuario: $env:USERNAME   Administrador: $ehAdmin"
L ("Data: {0:dd/MM/yyyy HH:mm}   Duracao: {1:N0} s" -f $inicio, ((Get-Date) - $inicio).TotalSeconds)
L "Windows: $($os.Caption) $($os.Version) (build $($os.BuildNumber))   Ligado desde: $($os.LastBootUpTime)"
L "Processador: $($cpuInfo.Name.Trim()) ($nucleos nucleos logicos)   RAM: $([Math]::Round($cs.TotalPhysicalMemory / 1GB, 1)) GB"
L
L 'LEGENDA: ALTO (>=8 pontos) / MEDIO (4-7) / BAIXO (1-3). A pontuacao e uma TRIAGEM, nao um veredito.'
L 'Itens AUTOMOTIVOS sao sempre marcados como PRESERVAR: nunca apagar; se tiverem sinais, conferir manualmente.'

Secao '1. DESEMPENHO'
$cpuM = [Math]::Round(($medSis | Measure-Object CPU_pct -Average).Average, 1); $cpuX = ($medSis | Measure-Object CPU_pct -Maximum).Maximum
$ramM = [Math]::Round(($medSis | Measure-Object RAM_usada_pct -Average).Average, 1)
$dkM = [Math]::Round(($medSis | Measure-Object Disco_ocupado_pct -Average).Average, 1); $dkX = ($medSis | Measure-Object Disco_ocupado_pct -Maximum).Maximum
$filaM = [Math]::Round(($medSis | Measure-Object Disco_fila -Average).Average, 2)
L "Medicao: $nAmostras amostras em ~$SegundosAmostragem s"
L "CPU total: media $cpuM% | pico $cpuX%"
L "RAM usada: media $ramM% de $([Math]::Round($os.TotalVisibleMemorySize / 1MB, 1)) GB   (memoria comprometida: $([Math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB, 1)) de $([Math]::Round($os.TotalVirtualMemorySize / 1MB, 1)) GB)"
L "Disco ocupado: media $dkM% | pico $dkX% | fila media $filaM"
if ($cpuM -ge 70) { L '  >> CPU muito alta em repouso: possivel minerador ou processo travado.' }
if ($ramM -ge 85) { L '  >> RAM quase esgotada: o PC fica lento e usa o disco como memoria.' }
if ($dkM -ge 60) { L '  >> Disco muito ocupado: verifique os processos com mais I/O abaixo e a saude do disco.' }
L; L 'Volumes:'; Itens $volumes @('Unidade', 'Nome', 'Total_GB', 'Livre_GB', 'Livre_pct')
foreach ($v in $volumes) { if ($v.Livre_pct -lt 10) { L "  >> Pouco espaco livre em $($v.Unidade) ($($v.Livre_pct)%)." } }
L; L 'Discos fisicos:'; Itens $discosFisicos @('FriendlyName', 'MediaType', 'BusType', 'HealthStatus', 'Tamanho_GB')
if ($confiab) { Itens $confiab @('DeviceId', 'Temperature', 'Wear', 'ReadErrorsTotal', 'WriteErrorsTotal', 'PowerOnHours') }
L; L 'Top 10 processos por CPU (media durante a medicao):'
Itens ($listaProc | Sort-Object CPU_medio_pct -Descending | Select-Object -First 10) @('Nome', 'PID', 'CPU_medio_pct', 'CPU_max_pct', 'RAM_MB', 'Risco', 'Automotivo')
L; L 'Top 10 processos por RAM:'
Itens ($listaProc | Sort-Object RAM_MB -Descending | Select-Object -First 10) @('Nome', 'PID', 'RAM_MB', 'CPU_medio_pct', 'Risco', 'Automotivo')
L; L 'Top 10 processos por disco/IO (MB/s medio):'
Itens ($listaProc | Sort-Object IO_medio_MBs -Descending | Select-Object -First 10) @('Nome', 'PID', 'IO_medio_MBs', 'CPU_medio_pct', 'Risco', 'Automotivo')

Secao '2. INDICADORES DOS VIRUS JA CONHECIDOS (Synaptics / Mofksys)'
$conhecidos = @()
if (Test-Path "$env:ProgramData\Synaptics") { $conhecidos += "Pasta $env:ProgramData\Synaptics EXISTE" }
$conhecidos += @(@($listaProc) + @($persist) + @($servicos) + @($recentes) | Where-Object { $_.Motivos -match 'Synaptics|Mofksys' } | ForEach-Object { "$($_.Nome)$($_.Arquivo) $($_.Caminho) -> $($_.Motivos)" })
if ($dnsIoc.Count) { $conhecidos += $dnsIoc | ForEach-Object { "DNS: $($_.Entry) -> $($_.Data)" } }
if ($conhecidos.Count) { foreach ($c in ($conhecidos | Select-Object -Unique)) { L " - $c" }; L '  >> Rode o AntiSynaptics: ele recupera os programas sem apaga-los.' } else { L ' (nenhum)' }

Secao 'INVESTIGACAO DETALHADA (processos pedidos e todos os de risco ALTO)'
if ($Inv.Length) { L $Inv.ToString().TrimEnd() } else { L ' (nenhum processo pedido e nenhum de risco ALTO)' }

Secao '3. PROCESSOS EM EXECUCAO COM SINAIS (ALTO/MEDIO)'
Itens ($listaProc | Where-Object { $_.Risco -in 'ALTO', 'MEDIO' }) @('Risco', 'Pontos', 'Recomendacao', 'Nome', 'PID', 'Caminho', 'Motivos', 'Assinante', 'Empresa', 'CPU_medio_pct', 'Destinos', 'SHA256')

Secao '4. INICIALIZACAO AUTOMATICA COM SINAIS (Run, Inicializar, tarefas, WMI, Winlogon)'
Itens ($persist | Where-Object { $_.Risco -in 'ALTO', 'MEDIO' }) @('Risco', 'Pontos', 'Recomendacao', 'Tipo', 'Local', 'Nome', 'Comando', 'Motivos', 'SHA256')
if ($wmiFiltrosLista) { L; L 'Filtros de eventos WMI (raros em PCs comuns):'; Itens $wmiFiltrosLista @('Name', 'Query') }

Secao '5. SERVICOS E DRIVERS NAO-MICROSOFT COM SINAIS'
Itens ($servicos | Where-Object { $_.Risco -in 'ALTO', 'MEDIO' }) @('Risco', 'Recomendacao', 'Nome', 'Exibicao', 'Estado', 'Arquivo', 'Motivos', 'Empresa', 'SHA256')
L; L 'Drivers:'
Itens ($drivers | Where-Object { $_.Risco -in 'ALTO', 'MEDIO' }) @('Risco', 'Recomendacao', 'Nome', 'Estado', 'Arquivo', 'Motivos', 'Empresa', 'SHA256')

Secao '6. ARQUIVOS NOVOS EM PASTAS DE USUARIO COM SINAIS'
Itens ($recentes | Where-Object { $_.Risco -in 'ALTO', 'MEDIO' }) @('Risco', 'Recomendacao', 'Arquivo', 'Modificado', 'Motivos', 'SHA256') 50

Secao '7. REDE'
L 'Processos com conexoes externas:'
Itens ($listaProc | Where-Object Conexoes_externas -gt 0 | Sort-Object Conexoes_externas -Descending) @('Nome', 'PID', 'Conexoes_externas', 'Destinos', 'Assinatura', 'Risco', 'Automotivo') 30
L; L 'Portas abertas para a rede (escutando):'
Itens ($listaProc | Where-Object { $_.Portas_escuta } | Sort-Object Nome) @('Nome', 'PID', 'Portas_escuta', 'Assinatura', 'Automotivo') 40
L; L "Arquivo hosts (linhas ativas): $(if ($hosts) { $hosts -join ' | ' } else { '(nenhuma)' })"
L "Proxy do usuario: ativo=$($proxy.ProxyEnable) servidor=$($proxy.ProxyServer) script=$($proxy.AutoConfigURL)"
L "Proxy do sistema (WinHTTP): $winhttp"
L "Cache DNS: $(@($dns).Count) entradas; com indicadores suspeitos: $($dnsIoc.Count)"
foreach ($d in $dnsIoc) { L "  >> $($d.Entry) -> $($d.Data)" }

Secao '8. WINDOWS DEFENDER'
if ($mpStatus) {
    L "Antivirus ativo: $($mpStatus.AntivirusEnabled) | Protecao em tempo real: $($mpStatus.RealTimeProtectionEnabled) | Protecao contra adulteracao: $($mpStatus.IsTamperProtected)"
    L "Assinaturas atualizadas em: $($mpStatus.AntivirusSignatureLastUpdated) | Ultima verificacao rapida: $($mpStatus.QuickScanEndTime) | completa: $($mpStatus.FullScanEndTime)"
    if (-not $mpStatus.RealTimeProtectionEnabled) { L '  >> Protecao em tempo real DESLIGADA: muitos virus desligam o Defender.' }
} else { L 'Nao foi possivel consultar o Defender (pode haver outro antivirus instalado).' }
L 'Exclusoes configuradas (virus costumam se adicionar aqui; ferramentas automotivas tambem pedem exclusoes):'
foreach ($tipo in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') {
    foreach ($e in @($mpPref.$tipo)) {
        if (-not $e) { continue }
        $tag = if ("$e" -match $RegexAutomotivo -or (Test-CaminhoAutomotivo "$e")) { '[AUTOMOTIVO - PRESERVAR]' } else { '[CONFERIR]' }
        L "  $tag ${tipo}: $e"
    }
}
L; L 'Deteccoes recentes do Defender:'
Itens ($deteccoes | Select-Object -First 25) @('Data', 'Ameaca', 'Acao_ok', 'Automotivo', 'Recursos')

Secao '9. FERRAMENTAS AUTOMOTIVAS IDENTIFICADAS (PRESERVAR)'
Itens $ferramentas @('Origem', 'Nome', 'Fabricante', 'Versao', 'Pasta') 80
L; L 'Itens automotivos com sinais (conferir manualmente, NAO apagar):'
Itens (@($listaProc) + @($persist) + @($servicos) + @($drivers) | Where-Object { $_.Automotivo -and $_.Pontos -ge 4 }) @('Nome', 'Caminho', 'Arquivo', 'Motivos', 'SHA256') 40

Secao 'ARQUIVOS GERADOS'
L 'processos.csv, inicializacao_automatica.csv, servicos.csv, drivers.csv, arquivos_recentes.csv, rede_tcp.csv,'
L 'dns_cache.csv, defender_deteccoes.csv, ferramentas_automotivas.csv, desempenho_sistema.csv, wmi_filtros.csv'
L 'Os hashes SHA-256 podem ser consultados manualmente em virustotal.com (busca por hash, sem enviar o arquivo).'
L 'Atencao: linhas de comando e cache DNS podem conter dados pessoais; revise antes de compartilhar fora da equipe.'

$utf8Bom = New-Object Text.UTF8Encoding($true)
[IO.File]::WriteAllText($RelatorioTxt, $R.ToString(), $utf8Bom)
[IO.File]::WriteAllText((Join-Path $PastaSaida 'RESUMO.txt'), $R.ToString(), $utf8Bom)
$zip = "$PastaSaida.zip"
Compress-Archive -Path (Join-Path $PastaSaida '*') -DestinationPath $zip -Force

Write-Host ''
Write-Host '=====================================================================' -ForegroundColor Green
Write-Host " Concluido em $([int]((Get-Date) - $inicio).TotalSeconds) s. Nada foi alterado no computador." -ForegroundColor Green
Write-Host " Relatorio: $RelatorioTxt" -ForegroundColor Green
Write-Host " Detalhes:  $PastaSaida" -ForegroundColor Green
Write-Host " Pacote:    $zip   <- envie este arquivo para analise" -ForegroundColor Green
Write-Host '=====================================================================' -ForegroundColor Green
$alto = @(@($listaProc) + @($persist) + @($servicos) + @($drivers) + @($recentes) | Where-Object Risco -eq 'ALTO').Count
$medio = @(@($listaProc) + @($persist) + @($servicos) + @($drivers) + @($recentes) | Where-Object Risco -eq 'MEDIO').Count
Write-Host " Itens ALTO: $alto   MEDIO: $medio   Ferramentas automotivas: $($ferramentas.Count)" -ForegroundColor Yellow
