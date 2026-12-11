<#
.SYNOPSIS
    Investigacao de fraude bancaria / roubo de dados (SOMENTE LEITURA).

.DESCRIPTION
    Feito para o caso "alguem acessou o banco neste PC e logo em seguida houve
    transferencias que ninguem autorizou". Procura o que costuma estar por tras disso:

      1. Ferramentas de acesso remoto (AnyDesk, TeamViewer, RustDesk, ScreenConnect,
         NetSupport, VNC...) e os LOGS DE CONEXAO delas (quem entrou e quando).
      2. Programas de terceiros SEM ASSINATURA digital: em execucao, com conexao com a
         internet, na inicializacao automatica (Run, Startup, tarefas, servicos, WMI...)
         e nas pastas em que o usuario grava (AppData, ProgramData, Temp, Downloads...).
      3. DLL sem assinatura ao lado de programa assinado (sequestro de DLL, tecnica
         muito usada por trojans bancarios brasileiros), AutoIt, scripts .vbs/.js/.hta.
      4. Navegadores: extensoes fora da loja ou com permissao para ler/alterar todas as
         paginas, extensoes forcadas por politica e atalhos com --load-extension.
      5. Interceptacao: proxy/PAC, arquivo hosts, DNS e certificados raiz instalados.
      6. Modulo de seguranca dos bancos (Warsaw / GAS Tecnologia) desligado.
      7. Windows Defender desligado, exclusoes e deteccoes.
      8. Acesso remoto pelo Windows (RDP), contas criadas e administradores.
      9. Programas instalados recentemente e historico do PowerShell.

    NADA e alterado, finalizado ou apagado. So e gravada a pasta do relatorio.

    Saida (padrao em C:\):
      C:\Fraude_<PC>_<data>\relatorio.txt     resumo, do risco mais alto para o mais baixo
      C:\Fraude_<PC>_<data>\achados.csv       todos os achados (abre no Excel)
      C:\Fraude_<PC>_<data>\logs\             copias dos logs das ferramentas remotas,
                                              do hosts e do historico do PowerShell
      C:\Fraude_<PC>_<data>.zip               tudo junto, para enviar para analise

.PARAMETER Dias
    Janela para "recente" (arquivos novos, instalacoes, logons). Padrao: 120 dias.
.PARAMETER PastaSaida
    Onde gravar o relatorio. Padrao: C:\  (use um pendrive para nao gravar no PC)
.PARAMETER Completo
    Tambem verifica a assinatura de TODOS os .exe em Program Files (mais lento).
#>
[CmdletBinding()]
param(
    [int]$Dias = 120,
    [string]$PastaSaida,
    [switch]$Completo
)

$ErrorActionPreference = 'SilentlyContinue'
$Versao = '1.0'
$inicio = Get-Date
$limite = $inicio.AddDays(-$Dias)
if (-not $PastaSaida) { $PastaSaida = "$env:SystemDrive\" }
$Nome = "Fraude_{0}_{1}" -f $env:COMPUTERNAME, $inicio.ToString('yyyyMMdd_HHmmss')
$Saida = Join-Path $PastaSaida $Nome
$PastaLogs = Join-Path $Saida 'logs'
New-Item -ItemType Directory -Force -Path $PastaLogs -ErrorAction Stop | Out-Null

$ehAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$windir = $env:windir
$Achados = New-Object System.Collections.Generic.List[object]

function Etapa([string]$t) { Write-Host ("[{0}] (+{1:N0}s) {2}" -f (Get-Date -Format 'HH:mm:ss'), ((Get-Date) - $inicio).TotalSeconds, $t) -ForegroundColor Cyan }

# Risco: ALTO (investigar ja), MEDIO (conferir), INFO (contexto)
function Achado([string]$categoria, [string]$risco, [string]$item, [string]$detalhe, [string]$caminho = '') {
    $Achados.Add([pscustomobject]@{
        Risco = $risco; Categoria = $categoria; Item = $item; Detalhe = $detalhe; Caminho = $caminho
    })
}

# ---------------------------------------------------------------------------
# Utilitarios
# ---------------------------------------------------------------------------
$PerfisUsuario = @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force |
    Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0') -and (Test-Path (Join-Path $_.FullName 'AppData')) })

$PastasGravaveis = New-Object System.Collections.Generic.List[string]
foreach ($p in $PerfisUsuario) {
    foreach ($s in 'AppData\Roaming', 'AppData\Local', 'AppData\LocalLow', 'Downloads', 'Desktop', 'Documents', 'Music', 'Videos', 'Pictures') {
        $PastasGravaveis.Add((Join-Path $p.FullName $s))
    }
}
foreach ($s in "$env:ProgramData", "$env:SystemDrive\Users\Public", "$windir\Temp") { $PastasGravaveis.Add($s) }

function Test-Gravavel([string]$p) {
    if (-not $p -or -not [IO.Path]::IsPathRooted($p) -or $p -match '^\\(?!\\)') { return $false }
    if ($p.StartsWith("$env:ProgramData\Microsoft\Windows Defender\", [StringComparison]::OrdinalIgnoreCase)) { return $false }
    foreach ($g in $PastasGravaveis) { if ($p.StartsWith($g + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    # pastas criadas direto na raiz do disco (ex.: C:\abc\programa.exe)
    $raiz = [IO.Path]::GetPathRoot($p)
    $sub = $p.Substring($raiz.Length).Split('\')[0]
    if ($sub -and $sub -notin @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users')) { return $true }
    return $false
}

# Malware se instala LOGO NA ENTRADA destas pastas (ex.: AppData\Roaming\abc\x.exe);
# ferramentas legitimas costumam ficar mais fundo (ex.: ...\mingw64\bin\x.exe).
$BasesMalware = New-Object System.Collections.Generic.List[string]
foreach ($p in $PerfisUsuario) { foreach ($s in 'AppData\Roaming', 'AppData\Local', 'AppData\LocalLow', 'AppData\Local\Temp') { $BasesMalware.Add((Join-Path $p.FullName $s)) } }
foreach ($s in "$env:ProgramData", "$env:SystemDrive\Users\Public", "$windir\Temp") { $BasesMalware.Add($s) }
function Test-LocalMalware([string]$p) {
    if (-not $p) { return $false }
    $dir = [IO.Path]::GetDirectoryName($p)
    foreach ($b in $BasesMalware) { if ($dir.Equals($b, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    foreach ($b in $BasesMalware) {
        if ($dir.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase) -and $dir.Substring($b.Length + 1) -notmatch '\\') {
            if ($dir.Substring($b.Length + 1) -match '^(Microsoft|Packages|Programs|Temp)$') { return $false }
            return $true
        }
    }
    return $false
}
$DllsSistema = @{}
foreach ($d in "$windir\System32", "$windir\SysWOW64") { foreach ($f in [IO.Directory]::GetFiles($d, '*.dll')) { $DllsSistema[[IO.Path]::GetFileName($f).ToLowerInvariant()] = $true } }

function Get-CaminhoDoComando([string]$cmd) {
    if ([string]::IsNullOrWhiteSpace($cmd)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    # Drivers e servicos do Windows: "\SystemRoot\...", "\??\C:\..." e "system32\..." (relativo)
    $c = $c -replace '^(?i)\\SystemRoot\\', ($windir + '\') -replace '^\\\?\?\\', ''
    if ($c -match '^(?i)system32\\') { $c = Join-Path $windir $c }
    if ($c.StartsWith('"')) { $f = $c.IndexOf('"', 1); if ($f -gt 1) { return $c.Substring(1, $f - 1) } }
    $m = [regex]::Match($c, '^(.+?\.(exe|scr|com|pif|bat|cmd|vbs|js|jse|wsf|hta|ps1|dll|msi|sys|drv))(\s|,|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}

# Scripts executados por interpretador: o alvo real e o script, nao o wscript/rundll32/powershell
function Get-AlvoReal([string]$cmd) {
    $exe = Get-CaminhoDoComando $cmd
    if (-not $exe) { return $null }
    $n = [IO.Path]::GetFileName($exe).ToLowerInvariant()
    if ($n -in @('wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'msiexec.exe')) {
        $m = [regex]::Matches([Environment]::ExpandEnvironmentVariables($cmd), '"?([A-Za-z]:\\[^"]+?\.(vbs|js|jse|wsf|hta|ps1|dll|bat|cmd|a3x|msi))"?', 'IgnoreCase')
        if ($m.Count -gt 0) { return $m[0].Groups[1].Value }
    }
    return $exe
}

$CacheAss = @{}
# Tamanho da assinatura embutida no executavel (0 = nao tem), lido direto do cabecalho PE.
function Get-TamanhoAssinatura([string]$p) {
    try {
        $fs = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            $b = New-Object byte[] 1024
            $n = $fs.Read($b, 0, 1024)
            if ($n -lt 64 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return -1 }
            $pe = [BitConverter]::ToInt32($b, 0x3C)
            if ($pe -lt 0 -or $pe + 0x100 -gt $n) { return -1 }
            $magic = [BitConverter]::ToUInt16($b, $pe + 24)
            $dd = $pe + 24 + $(if ($magic -eq 0x20B) { 112 } else { 96 })
            if ($dd + 40 -gt $n) { return -1 }
            return [BitConverter]::ToUInt32($b, $dd + 36)
        } finally { $fs.Dispose() }
    } catch { return -1 }
}
# Status: VALIDA | EXPIRADA (assinada, mas vencida/sem carimbo de tempo) | INVALIDA (alterada) | SEM
# -Rapido (varredura em massa): so le o cabecalho e o certificado embutido, sem conferir o hash.
# Arquivos sem assinatura embutida em C:\Windows ainda passam pela verificacao completa (catalogo).
function Get-Ass([string]$p, [switch]$Rapido) {
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
    $k = $p.ToLowerInvariant()
    if ($CacheAss.ContainsKey($k)) { return $CacheAss[$k] }
    $r = [pscustomobject]@{ Status = 'SEM'; Assinante = ''; Microsoft = $false }
    $tam = Get-TamanhoAssinatura $p
    # Sem assinatura embutida: na varredura em massa (pastas do usuario) conclui na hora;
    # fora dela, ainda pode ser assinado por catalogo (componentes do Windows em Program Files).
    if ($Rapido -and $tam -eq 0 -and -not $p.StartsWith($windir, [StringComparison]::OrdinalIgnoreCase)) { $CacheAss[$k] = $r; return $r }
    if ($Rapido -and $tam -gt 0) {
        try {
            $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 ([Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($p))
            $r.Assinante = $c.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            $r.Microsoft = ($c.Subject -match 'O=Microsoft Corporation')
            $r.Status = 'VALIDA'
            $CacheAss[$k] = $r
            return $r
        } catch { }
    }
    $s = Get-AuthenticodeSignature -LiteralPath $p
    if ($s) {
        if ($s.SignerCertificate) {
            $cn = $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            $r.Assinante = $cn
            $r.Microsoft = ($s.SignerCertificate.Subject -match 'O=Microsoft Corporation')
        }
        switch ("$($s.Status)") {
            'Valid' { $r.Status = 'VALIDA' }
            'NotSigned' { $r.Status = 'SEM' }
            'HashMismatch' { $r.Status = 'INVALIDA' }
            default { if ($s.SignerCertificate) { $r.Status = 'EXPIRADA' } else { $r.Status = 'SEM' } }
        }
    }
    $CacheAss[$k] = $r
    return $r
}

function Get-Sha256([string]$p) { try { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } catch { '' } }

function Desc-Ass($a) {
    if (-not $a) { return 'arquivo nao encontrado' }
    switch ($a.Status) {
        'VALIDA' { "assinado por $($a.Assinante)" }
        'EXPIRADA' { "assinado por $($a.Assinante), certificado vencido/sem carimbo de tempo" }
        'INVALIDA' { "ASSINATURA INVALIDA (arquivo alterado depois de assinado; assinante declarado: $($a.Assinante))" }
        default { 'SEM ASSINATURA' }
    }
}

# Avalia um executavel de terceiros: devolve o risco ou $null se nao chama atencao
function Avaliar-Arquivo([string]$p, [bool]$emExecucao, [bool]$naInicializacao) {
    $a = Get-Ass $p
    if (-not $a) { return $null }
    if ($a.Microsoft -and $a.Status -eq 'VALIDA') { return $null }
    $grav = Test-Gravavel $p
    if ($a.Status -eq 'INVALIDA') { return 'ALTO' }
    if ($a.Status -eq 'SEM') {
        if ($grav -and ($emExecucao -or $naInicializacao)) { return 'ALTO' }
        return 'MEDIO'
    }
    if ($a.Status -eq 'EXPIRADA' -and $grav -and ($emExecucao -or $naInicializacao)) { return 'MEDIO' }
    return $null
}

# Ferramentas de acesso remoto (legitimas, mas o golpe mais comum usa uma delas)
$Remotos = [ordered]@{
    'AnyDesk'            = 'anydesk'
    'TeamViewer'         = 'teamviewer|tv_w32|tv_x64'
    'RustDesk'           = 'rustdesk'
    'ScreenConnect/ConnectWise' = 'screenconnect|connectwisecontrol|connectwise'
    'NetSupport Manager' = 'client32\.exe|netsupport|pcicfgui|nsm\.exe'
    'Splashtop'          = 'splashtop|srmanager|srservice'
    'LogMeIn/GoTo'       = 'logmein|lmiguardian|gotoassist|goto opener|gotoresolve'
    'Supremo'            = 'supremo'
    'UltraViewer'        = 'ultraviewer'
    'VNC (Tight/Ultra/Real/Tiger)' = 'tvnserver|winvnc|vncserver|tightvnc|ultravnc|uvnc_|tigervnc'
    'Ammyy Admin'        = 'ammyy|aa_v3'
    'Radmin'             = 'radmin|rserver3|r_server'
    'Remote Utilities'   = 'rutserv|rfusclient|remote utilities'
    'MeshCentral'        = 'meshagent'
    'DWService'          = 'dwagent|dwagsvc'
    'AeroAdmin'          = 'aeroadmin'
    'Atera'              = 'ateraagent|atera networks|\\atera\\'
    'NinjaOne'           = 'ninjarmm'
    'Zoho Assist'        = 'zohoassist|zaservice|zohomeeting'
    'Action1'            = 'action1'
    'SimpleHelp'         = 'simplehelp|simpleservice|remote access service'
    'Chrome Remote Desktop' = 'remoting_host|chrome remote desktop'
    'HopToDesk'          = 'hoptodesk'
    'Iperius Remote'     = 'iperiusremote'
    'Alpemix'            = 'alpemix'
    'Getscreen'          = 'getscreen'
    'RemotePC'           = 'remotepc'
    'Tactical RMM'       = 'tacticalrmm|tacticalagent'
    'Assistencia Rapida (Windows)' = 'quickassist'
}
function Get-Remoto([string]$texto) {
    if (-not $texto) { return $null }
    foreach ($k in $Remotos.Keys) { if ($texto -match $Remotos[$k]) { return $k } }
    return $null
}

$Bancos = 'bb\.com\.br|bancobrasil|caixa\.gov\.br|itau|bradesco|santander|sicoob|sicredi|bancointer|inter\.co|nubank|btgpactual|banrisul|c6bank|safra|mercantil|banco|pix|gerencianet|efi\.com|pagseguro|mercadopago|stone\.com|cora\.com|original\.com'

# ===========================================================================
Etapa "Investigacao de fraude bancaria $Versao - $env:COMPUTERNAME - somente leitura"
if (-not $ehAdmin) { Write-Host '  AVISO: sem administrador, parte das informacoes nao sera lida.' -ForegroundColor Yellow }

# ===========================================================================
# 1. Processos e conexoes
# ===========================================================================
Etapa '1/10 Processos em execucao e conexoes com a internet'
$conexoes = @{}
try {
    foreach ($c in Get-NetTCPConnection -State Established) {
        if ($c.RemoteAddress -match '^(127\.|::1|0\.0\.0\.0|::$)') { continue }
        $k = [int]$c.OwningProcess
        if (-not $conexoes.ContainsKey($k)) { $conexoes[$k] = New-Object System.Collections.Generic.List[string] }
        $conexoes[$k].Add("$($c.RemoteAddress):$($c.RemotePort)")
    }
} catch { }
$escutando = @{}
try { foreach ($c in Get-NetTCPConnection -State Listen) { $escutando[[int]$c.OwningProcess] = $true } } catch { }

$procs = @(Get-CimInstance Win32_Process)
$porPid = @{}; foreach ($p in $procs) { $porPid[[int]$p.ProcessId] = $p }
$listaProc = New-Object System.Collections.Generic.List[object]
foreach ($p in $procs) {
    $exe = $p.ExecutablePath
    $con = ''
    if ($conexoes.ContainsKey([int]$p.ProcessId)) { $con = ($conexoes[[int]$p.ProcessId] | Select-Object -Unique) -join ' ' }
    $pai = $porPid[[int]$p.ParentProcessId]
    $a = Get-Ass $exe
    $listaProc.Add([pscustomobject]@{
        PID = $p.ProcessId; Nome = $p.Name; Caminho = $exe; Assinatura = (Desc-Ass $a)
        Pai = $(if ($pai) { "$($pai.Name) ($($pai.ProcessId))" } else { "$($p.ParentProcessId)" })
        Inicio = $p.CreationDate; Conexoes = $con; Comando = $p.CommandLine
    })
    $rem = Get-Remoto ("$($p.Name) $exe")
    if ($rem) {
        Achado 'Acesso remoto' 'ALTO' "$rem EM EXECUCAO (PID $($p.ProcessId))" ("$(Desc-Ass $a); conexoes: $con; confirme se a empresa usa esta ferramenta e veja os logs de conexao") $exe
        continue
    }
    if (-not $exe) { continue }
    $risco = Avaliar-Arquivo $exe $true $false
    if ($con -and $risco -eq 'MEDIO') { $risco = 'ALTO' }
    if ($risco) {
        $extra = ''; if ($con) { $extra = "; CONECTADO A: $con" }; if ($escutando.ContainsKey([int]$p.ProcessId)) { $extra += '; aceitando conexoes (porta aberta)' }
        Achado 'Processo' $risco "$($p.Name) (PID $($p.ProcessId))" ("$(Desc-Ass $a)$extra; pai: $($listaProc[-1].Pai); comando: $($p.CommandLine)") $exe
    }
    if ($p.CommandLine -match '(?i)-enc(odedcommand)?\s|frombase64string|downloadstring|invoke-expression|iex\s*\(|-w(indowstyle)?\s+hid') {
        Achado 'Processo' 'ALTO' "$($p.Name) (PID $($p.ProcessId)) com comando ofuscado/oculto" $p.CommandLine $exe
    }
}
$listaProc | Export-Csv (Join-Path $Saida 'processos.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'

# ===========================================================================
# 2. Ferramentas de acesso remoto instaladas e logs de conexao
# ===========================================================================
Etapa '2/10 Ferramentas de acesso remoto e logs de conexao'
$instalados = New-Object System.Collections.Generic.List[object]
$chavesUninst = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
foreach ($sid in (Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
    $chavesUninst += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
}
foreach ($ch in $chavesUninst) {
    foreach ($e in Get-ItemProperty $ch) {
        if (-not $e.DisplayName) { continue }
        $data = $null
        if ($e.InstallDate -match '^\d{8}$') { try { $data = [datetime]::ParseExact($e.InstallDate, 'yyyyMMdd', $null) } catch { } }
        $instalados.Add([pscustomobject]@{ Nome = $e.DisplayName; Editor = $e.Publisher; Versao = $e.DisplayVersion; Instalado = $data; Local = $e.InstallLocation; Desinstalar = $e.UninstallString })
    }
}
$instalados | Sort-Object Instalado -Descending | Export-Csv (Join-Path $Saida 'programas_instalados.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
foreach ($i in $instalados) {
    $rem = Get-Remoto ("$($i.Nome) $($i.Local)")
    if ($rem) { Achado 'Acesso remoto' 'ALTO' "$rem instalado: $($i.Nome) $($i.Versao)" ("instalado em $(if ($i.Instalado) { $i.Instalado.ToString('dd/MM/yyyy') } else { '?' }); editor: $($i.Editor)") $i.Local }
}
foreach ($s in Get-CimInstance Win32_Service) {
    $rem = Get-Remoto ("$($s.Name) $($s.DisplayName) $($s.PathName)")
    if ($rem) { Achado 'Acesso remoto' 'ALTO' "Servico de $rem`: $($s.Name) ($($s.State), inicio $($s.StartMode))" $s.PathName (Get-CaminhoDoComando $s.PathName) }
}
# Uma unica passada pelas pastas do usuario (listagem nativa do .NET, bem mais rapida que
# Get-ChildItem), pulando caches e pastas de desenvolvimento que so tem milhares de arquivos comuns.
$extExe = '.exe', '.scr', '.com', '.pif'
$extScript = '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.ps1', '.a3x', '.au3', '.bat', '.cmd'
$pularPastas = @{}
foreach ($n in 'node_modules', '.git', '__pycache__', 'Cache', 'Code Cache', 'GPUCache', 'Cache_Data', 'CacheStorage', 'Service Worker',
               'IndexedDB', 'blob_storage', 'ShaderCache', 'GrShaderCache', 'DawnCache', 'DawnGraphiteCache', '.nuget', 'site-packages', 'INetCache', 'WebCache') { $pularPastas[$n.ToLowerInvariant()] = $true }
$arquivos = New-Object System.Collections.Generic.List[IO.FileInfo]
$pilha = New-Object System.Collections.Generic.Stack[IO.DirectoryInfo]
foreach ($g in ($PastasGravaveis | Select-Object -Unique)) { if ([IO.Directory]::Exists($g)) { $pilha.Push((New-Object IO.DirectoryInfo $g)) } }
$visitadas = @{}
while ($pilha.Count -gt 0) {
    $d = $pilha.Pop()
    $kd = $d.FullName.ToLowerInvariant(); if ($visitadas.ContainsKey($kd)) { continue }; $visitadas[$kd] = $true
    try {
        foreach ($f in $d.EnumerateFiles()) {
            $ext = $f.Extension.ToLowerInvariant()
            if ($extExe -contains $ext) { $arquivos.Add($f) }
            elseif (($ext -eq '.dll' -or $extScript -contains $ext) -and $f.LastWriteTime -ge $limite) { $arquivos.Add($f) }
        }
        foreach ($s in $d.EnumerateDirectories()) {
            if ($s.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($pularPastas.ContainsKey($s.Name.ToLowerInvariant())) { continue }
            $pilha.Push($s)
        }
    } catch { }
}
# Versoes portateis (sem instalar), muito usadas no golpe: AnyDesk.exe baixado e executado
foreach ($f in $arquivos) {
    if ($extExe -notcontains $f.Extension.ToLowerInvariant()) { continue }
    $rem = Get-Remoto $f.Name
    if ($rem -and $f.Length -eq 0) { Achado 'Acesso remoto' 'INFO' "$rem portatil VAZIO (0 bytes): $($f.Name)" 'arquivo vazio (copia que nao terminou); nao executa nada' $f.FullName; continue }
    if ($rem) { Achado 'Acesso remoto' 'ALTO' "$rem portatil: $($f.Name)" ("modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')); $(Desc-Ass (Get-Ass $f.FullName))") $f.FullName }
}

# Logs de conexao: dizem QUEM entrou e QUANDO
$logsRemotos = New-Object System.Collections.Generic.List[string]
foreach ($p in @("$env:ProgramData\AnyDesk") + @($PerfisUsuario | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\AnyDesk' })) {
    foreach ($n in 'connection_trace.txt', 'ad.trace', 'ad_svc.trace') { $logsRemotos.Add((Join-Path $p $n)) }
}
foreach ($pf in "$env:ProgramFiles", "${env:ProgramFiles(x86)}") {
    $logsRemotos.Add((Join-Path $pf 'TeamViewer\Connections_incoming.txt'))
    foreach ($l in Get-ChildItem (Join-Path $pf 'TeamViewer') -Filter 'TeamViewer*_Logfile*.log' -File) { $logsRemotos.Add($l.FullName) }
}
foreach ($u in $PerfisUsuario) {
    $logsRemotos.Add((Join-Path $u.FullName 'AppData\Roaming\TeamViewer\Connections.txt'))
    foreach ($l in Get-ChildItem (Join-Path $u.FullName 'AppData\Roaming\RustDesk\log') -Recurse -File -Filter *.log) { $logsRemotos.Add($l.FullName) }
}
foreach ($l in Get-ChildItem "$env:ProgramData\ScreenConnect*", "$env:ProgramData\NetSupport*", "${env:ProgramFiles(x86)}\NetSupport\NetSupport Manager" -Recurse -File -Include *.log, *.txt) { $logsRemotos.Add($l.FullName) }
$i = 0
foreach ($l in ($logsRemotos | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $l -PathType Leaf)) { continue }
    $i++
    $dest = Join-Path $PastaLogs ("{0:D2}_{1}" -f $i, (($l -replace '[:\\]+', '_').TrimStart('_')))
    Copy-Item -LiteralPath $l -Destination $dest -Force
    # O connection_trace.txt do AnyDesk e UTF-16 sem BOM: detecta pelos bytes nulos
    $bytes = [IO.File]::ReadAllBytes($l)
    if ($bytes.Length -gt 4 * 1024 * 1024) { $bytes = $bytes[($bytes.Length - 4 * 1024 * 1024)..($bytes.Length - 1)] }
    $nulos = 0; for ($z = 1; $z -lt [Math]::Min(400, $bytes.Length); $z += 2) { if ($bytes[$z] -eq 0) { $nulos++ } }
    $enc = $(if ($nulos -gt 50) { [Text.Encoding]::Unicode } else { [Text.Encoding]::UTF8 })
    $linhas = @($enc.GetString($bytes) -split "`r?`n" | Select-Object -Last 4000)
    $entradas = @($linhas | Where-Object { $_ -match '(?i)incoming|outgoing|logged in from|remote id|accept|session' -and $_ -notmatch '(?i)client-id|relay_connector|punch_connector' })
    $recentes = @($entradas | Select-Object -Last 15)
    # Proprio ID do PC (linhas "Client-ID"), para nao confundir com quem conectou
    $proprios = @([regex]::Matches(($linhas -join "`n"), '(?i)client-id:\s*(\d{9,10})') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $ids = @([regex]::Matches(($entradas -join "`n"), '\b(\d{9,10})\b') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $proprios -notcontains $_ } | Select-Object -Unique)
    $det = "copiado para logs\; $($entradas.Count) linhas de conexao"
    if ($proprios.Count -gt 0) { $det += "; ID deste PC: " + ($proprios -join ', ') }
    if ($ids.Count -gt 0) { $det += "; IDs REMOTOS que conectaram: " + (($ids | Select-Object -First 15) -join ', ') }
    if ($recentes.Count -gt 0) { $det += "; ultimas: " + (($recentes | ForEach-Object { $_.Trim() }) -join ' || ') }
    Achado 'Acesso remoto' $(if ($entradas.Count -gt 0) { 'ALTO' } else { 'INFO' }) "Log de conexao: $([IO.Path]::GetFileName($l))" $det $l
}

# ===========================================================================
# 3. Inicializacao automatica
# ===========================================================================
Etapa '3/10 Inicializacao automatica (Run, Startup, tarefas, servicos, WMI, Winlogon, IFEO)'
function Avaliar-Persistencia([string]$tipo, [string]$onde, [string]$comando) {
    $alvo = Get-AlvoReal $comando
    $rem = Get-Remoto $comando
    if ($rem) { Achado 'Inicializacao' 'ALTO' "$tipo inicia $rem" "$onde = $comando" $alvo; return }
    if ($comando -match '(?i)-enc(odedcommand)?\s|frombase64string|downloadstring|\biex\b|mshta\s+(http|vbscript|javascript)|regsvr32.+/i:http|bitsadmin|certutil.+-urlcache') {
        Achado 'Inicializacao' 'ALTO' "$tipo com comando ofuscado/download" "$onde = $comando" $alvo; return
    }
    if (-not $alvo) { return }
    # Atalho "anunciado" de MSI: o alvo aparente e so o icone em C:\Windows\Installer\{GUID}\;
    # o programa real e resolvido pelo Windows Installer.
    if ($alvo -match '(?i)\\Windows\\Installer\\\{[0-9A-F-]+\}\\') { return }
    $ext = [IO.Path]::GetExtension($alvo).ToLowerInvariant()
    if ($ext -in @('.vbs', '.js', '.jse', '.wsf', '.hta', '.a3x', '.ps1', '.bat', '.cmd')) {
        Achado 'Inicializacao' $(if (Test-Gravavel $alvo) { 'ALTO' } else { 'MEDIO' }) "$tipo executa script $ext" "$onde = $comando" $alvo; return
    }
    if (-not (Test-Path -LiteralPath $alvo)) {
        if (Test-Gravavel $alvo) { Achado 'Inicializacao' 'MEDIO' "$tipo aponta para arquivo inexistente" "$onde = $comando" $alvo }
        return
    }
    $risco = Avaliar-Arquivo $alvo $false $true
    if ($risco) { Achado 'Inicializacao' $risco "$tipo`: $([IO.Path]::GetFileName($alvo))" ("$(Desc-Ass (Get-Ass $alvo)); $onde = $comando; SHA256 $(Get-Sha256 $alvo)") $alvo }
}

$raizesReg = @(@{ N = 'HKLM'; P = 'HKLM:' })
foreach ($sid in (Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) { $raizesReg += @{ N = "HKU\$($sid.PSChildName)"; P = "Registry::HKEY_USERS\$($sid.PSChildName)" } }
$subRun = 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\RunServices',
          'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
          'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'Software\Microsoft\Windows NT\CurrentVersion\Windows'
foreach ($r in $raizesReg) {
    foreach ($s in $subRun) {
        $k = Get-Item -LiteralPath (Join-Path $r.P $s)
        if (-not $k) { continue }
        foreach ($v in $k.GetValueNames()) {
            if ($s -like '*NT\CurrentVersion\Windows' -and $v -notin @('Load', 'Run')) { continue }
            $val = "$($k.GetValue($v))"; if (-not $val) { continue }
            Avaliar-Persistencia 'Registro Run' "$($r.N)\$s\$v" $val
        }
    }
}
# Winlogon, IFEO, AppInit
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -notmatch '^\s*explorer\.exe\s*$') { Achado 'Inicializacao' 'ALTO' 'Winlogon Shell alterado' $wl.Shell }
if ($wl.Userinit -and $wl.Userinit -notmatch '^\s*[A-Za-z]:\\Windows\\system32\\userinit\.exe,?\s*$') { Achado 'Inicializacao' 'ALTO' 'Winlogon Userinit alterado' $wl.Userinit }
foreach ($k in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    $d = (Get-ItemProperty $k.PSPath).Debugger
    if ($d) { Achado 'Inicializacao' 'ALTO' "IFEO Debugger em $($k.PSChildName)" "ao abrir $($k.PSChildName) o Windows roda: $d" (Get-CaminhoDoComando $d) }
}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $ai = Get-ItemProperty $k
    if ($ai.AppInit_DLLs) { Achado 'Inicializacao' 'ALTO' 'AppInit_DLLs (DLL carregada em todo programa)' $ai.AppInit_DLLs }
}
# Pastas Inicializar
$startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup") + @($PerfisUsuario | ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
$sh = New-Object -ComObject WScript.Shell
foreach ($st in $startups) {
    foreach ($f in Get-ChildItem $st -File -Force) {
        if ($f.Name -eq 'desktop.ini') { continue }
        $cmd = $f.FullName
        if ($f.Extension -eq '.lnk') { $l = $sh.CreateShortcut($f.FullName); $cmd = ('"{0}" {1}' -f $l.TargetPath, $l.Arguments) }
        Avaliar-Persistencia 'Pasta Inicializar' $f.FullName $cmd
    }
}
# Tarefas agendadas (fora as da Microsoft)
foreach ($t in Get-ScheduledTask) {
    foreach ($ac in $t.Actions) {
        if (-not $ac.Execute) { continue }
        $cmd = ('"{0}" {1}' -f $ac.Execute.Trim('"'), $ac.Arguments)
        if ($t.TaskPath -like '\Microsoft\*') {
            # tarefa "da Microsoft" apontando para fora do Windows e suspeita
            $alvo = Get-AlvoReal $cmd
            $alvo = [Environment]::ExpandEnvironmentVariables("$alvo")
            $aa = Get-Ass $alvo
            if ($alvo -and (Test-Gravavel $alvo) -and $alvo -notlike "$env:ProgramData\Microsoft\*" -and -not ($aa -and $aa.Microsoft -and $aa.Status -eq 'VALIDA')) { Achado 'Inicializacao' 'ALTO' "Tarefa disfarcada em \Microsoft: $($t.TaskPath)$($t.TaskName)" $cmd $alvo }
            continue
        }
        Avaliar-Persistencia 'Tarefa agendada' "$($t.TaskPath)$($t.TaskName) ($($t.State))" $cmd
    }
}
# Servicos e drivers fora do padrao
foreach ($s in Get-CimInstance Win32_Service) {
    if (-not $s.PathName) { continue }
    if (Get-Remoto ("$($s.Name) $($s.PathName)")) { continue }   # ja listado em acesso remoto
    $alvo = Get-AlvoReal $s.PathName
    if ($alvo -and $alvo -match '(?i)\\svchost\.exe$') { continue }
    Avaliar-Persistencia 'Servico' "$($s.Name) [$($s.DisplayName)] ($($s.State), $($s.StartMode))" $s.PathName
}
# WMI (persistencia sem arquivo)
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer) { Achado 'Inicializacao' 'ALTO' "WMI CommandLineEventConsumer: $($c.Name)" $c.CommandLineTemplate }
foreach ($c in Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer) { Achado 'Inicializacao' 'ALTO' "WMI ActiveScriptEventConsumer: $($c.Name)" ("$($c.ScriptFileName) $($c.ScriptText)".Substring(0, [Math]::Min(400, "$($c.ScriptFileName) $($c.ScriptText)".Length))) }

# ===========================================================================
# 4. Arquivos sem assinatura nas pastas do usuario
# ===========================================================================
Etapa "4/10 Executaveis, DLLs e scripts nas pastas do usuario (ultimos $Dias dias para DLL/scripts)"
Write-Host "    $($arquivos.Count) arquivos para conferir..."
$listaArq = New-Object System.Collections.Generic.List[object]
# Executaveis sem assinatura "so recentes" sao agrupados por pasta (PCs com ferramentas de
# desenvolvimento ou automotivas tem milhares); a lista completa fica no CSV.
$gruposMedio = [ordered]@{}
function Get-Grupo([string]$p) {
    $dir = [IO.Path]::GetDirectoryName($p)
    foreach ($g in ($PastasGravaveis | Sort-Object Length -Descending)) {
        if ($dir.StartsWith($g + '\', [StringComparison]::OrdinalIgnoreCase) -or $dir.Equals($g, [StringComparison]::OrdinalIgnoreCase)) {
            $rel = $dir.Substring([Math]::Min($dir.Length, $g.Length + 1)).Split('\') | Where-Object { $_ } | Select-Object -First 2
            return (@($g) + @($rel)) -join '\'
        }
    }
    return $dir
}
$n = 0
foreach ($f in $arquivos) {
    $n++; if ($n % 200 -eq 0) { Write-Host "    $n de $($arquivos.Count)" }
    $ext = $f.Extension.ToLowerInvariant()
    if ($extScript -contains $ext) {
        # Script solto logo na entrada de AppData/Temp/ProgramData/Public: tipico de dropper
        if (Test-LocalMalware $f.FullName) {
            $risco = $(if ($ext -in @('.bat', '.cmd')) { 'MEDIO' } else { 'ALTO' })
            Achado 'Arquivo' $risco "Script $ext em local tipico de malware: $($f.Name)" "modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm'))" $f.FullName
        } elseif ($ext -in @('.hta', '.vbe', '.jse', '.a3x', '.au3') -or ($ext -in @('.vbs', '.js', '.wsf') -and $f.DirectoryName -match '(?i)\\Users\\[^\\]+\\(Downloads|Desktop)$')) {
            # .hta/.vbe/.jse/AutoIt e scripts soltos em Downloads/Desktop: anexo de phishing tipico
            Achado 'Arquivo' 'ALTO' "Script $ext (anexo tipico de phishing): $($f.Name)" "modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')); NAO abra; envie para analise" $f.FullName
        } elseif ($ext -in @('.vbs', '.wsf')) {
            # tipos quase so usados por malware hoje: agrupados por pasta
            $k = Get-Grupo $f.FullName
            if (-not $gruposMedio.Contains($k)) { $gruposMedio[$k] = New-Object System.Collections.Generic.List[string] }
            $gruposMedio[$k].Add($f.Name)
        }
        continue
    }
    if ($f.Length -eq 0) { continue }   # arquivo vazio: nao executa nada
    $a = Get-Ass $f.FullName -Rapido
    if ($a.Microsoft -and $a.Status -eq 'VALIDA') { continue }
    $listaArq.Add([pscustomobject]@{ Arquivo = $f.FullName; Tamanho = $f.Length; Modificado = $f.LastWriteTime; Assinatura = (Desc-Ass $a) })
    if ($a.Status -eq 'VALIDA') { continue }
    if ($ext -eq '.dll') {
        # DLL sem assinatura ao lado de um .exe assinado = possivel sequestro de DLL
        $nomeSistema = $DllsSistema.ContainsKey($f.Name.ToLowerInvariant())
        $pastaPequena = (Test-LocalMalware $f.FullName) -and @([IO.Directory]::GetFiles($f.DirectoryName)).Count -le 8
        if (-not ($nomeSistema -or $pastaPequena)) { continue }
        $vizinhos = @([IO.Directory]::GetFiles($f.DirectoryName, '*.exe') | Where-Object { (Get-Ass $_ -Rapido).Status -eq 'VALIDA' } | ForEach-Object { New-Object IO.FileInfo $_ })
        if ($vizinhos.Count -gt 0 -and $a.Status -in @('SEM', 'INVALIDA') -and ($nomeSistema -or $pastaPequena)) {
            $porque = $(if ($nomeSistema) { 'tem o NOME DE UMA DLL DO WINDOWS (o programa carrega esta no lugar da verdadeira)' } else { 'pasta pequena em local tipico de malware' })
            Achado 'Arquivo' 'ALTO' "DLL sem assinatura ao lado de programa assinado: $($f.Name)" ("possivel sequestro de DLL: $porque (ao lado de $($vizinhos[0].Name), assinado por $((Get-Ass $vizinhos[0].FullName).Assinante)); modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')); SHA256 $(Get-Sha256 $f.FullName)") $f.FullName
        }
        continue
    }
    if ($a.Status -eq 'INVALIDA') { Achado 'Arquivo' 'ALTO' "Assinatura invalida: $($f.Name)" (Desc-Ass $a) $f.FullName; continue }
    if ($a.Status -eq 'SEM') {
        $risco = ''
        $motivos = @()
        if ($f.LastWriteTime -ge $limite) { $motivos += "novo (modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')))"; $risco = 'MEDIO' }
        if (Test-LocalMalware $f.FullName) { $motivos += 'local tipico de malware'; $risco = 'ALTO' }
        if ($f.Attributes -band [IO.FileAttributes]::Hidden) { $motivos += 'oculto'; $risco = 'ALTO' }
        if ($f.Name -match '(?i)^(svchost|explorer|lsass|csrss|winlogon|services|smss|spoolsv|dllhost|conhost|taskhost\w*|rundll32|chrome|msedge|firefox|update|updater|java|javaw|wininit|system)\.exe$') { $motivos += 'nome de programa do Windows/navegador'; $risco = 'ALTO' }
        if (-not $risco) { continue }   # antigo e em pasta comum: so no CSV (arquivos_terceiros.csv)
        if ($risco -eq 'MEDIO') {
            $k = Get-Grupo $f.FullName
            if (-not $gruposMedio.Contains($k)) { $gruposMedio[$k] = New-Object System.Collections.Generic.List[string] }
            $gruposMedio[$k].Add($f.Name)
            continue
        }
        Achado 'Arquivo' $risco "Executavel sem assinatura: $($f.Name)" (($motivos -join '; ') + "; $([math]::Round($f.Length / 1KB)) KB") $f.FullName
    }
}
foreach ($k in $gruposMedio.Keys) {
    $nomes = @($gruposMedio[$k] | Select-Object -Unique)
    $ex = ($nomes | Select-Object -First 6) -join ', '
    if ($nomes.Count -gt 6) { $ex += ", ... (+$($nomes.Count - 6))" }
    Achado 'Arquivo' 'MEDIO' "$($gruposMedio[$k].Count) executavel(is)/script(s) sem assinatura recente(s) em $k" "$ex - lista completa em arquivos_terceiros.csv" $k
}
if ($Completo) {
    Etapa '    (completo) executaveis sem assinatura em Program Files'
    foreach ($pf in "$env:ProgramFiles", "${env:ProgramFiles(x86)}") {
        foreach ($f in Get-ChildItem $pf -Recurse -Force -File -Include *.exe) {
            $a = Get-Ass $f.FullName
            if ($a.Status -in @('SEM', 'INVALIDA')) {
                $listaArq.Add([pscustomobject]@{ Arquivo = $f.FullName; Tamanho = $f.Length; Modificado = $f.LastWriteTime; Assinatura = (Desc-Ass $a) })
                if ($f.LastWriteTime -ge $limite -or $a.Status -eq 'INVALIDA') { Achado 'Arquivo' 'MEDIO' "Program Files sem assinatura: $($f.Name)" "modificado em $($f.LastWriteTime.ToString('dd/MM/yyyy HH:mm')); $(Desc-Ass $a)" $f.FullName }
            }
        }
    }
}
$listaArq | Export-Csv (Join-Path $Saida 'arquivos_terceiros.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'

# ===========================================================================
# 5. Navegadores
# ===========================================================================
Etapa '5/10 Navegadores: extensoes, politicas e atalhos'
$perigosas = 'webRequest|webRequestBlocking|declarativeNetRequest|debugger|nativeMessaging|proxy|clipboardRead|clipboardWrite|cookies|scripting|tabs|history|management|downloads|privacy'
$navs = @{ 'Chrome' = 'Google\Chrome\User Data'; 'Edge' = 'Microsoft\Edge\User Data'; 'Brave' = 'BraveSoftware\Brave-Browser\User Data'; 'Opera' = 'Opera Software\Opera Stable'; 'Vivaldi' = 'Vivaldi\User Data' }
$listaExt = New-Object System.Collections.Generic.List[object]
foreach ($u in $PerfisUsuario) {
    foreach ($nav in $navs.Keys) {
        $base = Join-Path $u.FullName ("AppData\Local\" + $navs[$nav])
        if ($nav -eq 'Opera') { $base = Join-Path $u.FullName ("AppData\Roaming\" + $navs[$nav]) }
        if (-not (Test-Path $base)) { continue }
        $perfis = @(Get-ChildItem $base -Directory | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })
        if ($nav -eq 'Opera') { $perfis = @(Get-Item $base) }
        foreach ($pf in $perfis) {
            $config = @{}
            foreach ($pref in 'Secure Preferences', 'Preferences') {
                $arq = Join-Path $pf.FullName $pref
                if (-not (Test-Path $arq)) { continue }
                try {
                    $j = Get-Content $arq -Raw | ConvertFrom-Json
                    if ($j.extensions.settings) { foreach ($pr in $j.extensions.settings.PSObject.Properties) { if (-not $config.ContainsKey($pr.Name)) { $config[$pr.Name] = $pr.Value } } }
                } catch { }
            }
            foreach ($ed in Get-ChildItem (Join-Path $pf.FullName 'Extensions') -Directory) {
                $man = Get-ChildItem $ed.FullName -Recurse -Filter manifest.json -Depth 1 | Select-Object -First 1
                if (-not $man) { continue }
                try { $m = Get-Content $man.FullName -Raw | ConvertFrom-Json } catch { continue }
                $nome = "$($m.name)"
                if ($nome -match '^__MSG_(.+)__$') {
                    $chave = $Matches[1]; $loc = "$($m.default_locale)"; if (-not $loc) { $loc = 'en' }
                    $msgs = Join-Path $man.DirectoryName "_locales\$loc\messages.json"
                    if (Test-Path $msgs) { try { $mj = Get-Content $msgs -Raw | ConvertFrom-Json; $pp = $mj.PSObject.Properties | Where-Object { $_.Name -ieq $chave } | Select-Object -First 1; if ($pp) { $nome = $pp.Value.message } } catch { } }
                }
                $perms = @($m.permissions) + @($m.host_permissions) + @($m.optional_permissions) | Where-Object { $_ -is [string] }
                $todas = @($perms | Where-Object { $_ -match '<all_urls>|^\*://\*/\*|^https?://\*/\*' }).Count -gt 0
                foreach ($cs in @($m.content_scripts)) { foreach ($mt in @($cs.matches)) { if ("$mt" -match '<all_urls>|^\*://\*/\*|^https?://\*/\*') { $todas = $true } } }
                $sens = @($perms | Where-Object { $_ -match "^($perigosas)$" })
                $cfg = $config[$ed.Name]
                # Da loja: atualiza pela loja (Chrome/Edge/Opera), marcada como da loja, ou componente do proprio navegador
                $daLoja = $false
                if ($m.update_url -match 'clients2\.google\.com|edge\.microsoft\.com|extension-updates\.opera\.com') { $daLoja = $true }
                elseif ($cfg -and $cfg.from_webstore -eq $true) { $daLoja = $true }
                elseif ($cfg -and "$($cfg.location)" -in @('5', '10')) { $daLoja = $true }
                if ($cfg -and "$($cfg.location)" -eq '4') { $daLoja = $false }   # 4 = descompactada (carregada a mao)
                $inst = ''
                if ($cfg -and $cfg.install_time) { try { $inst = [datetime]::FromFileTimeUtc([int64]$cfg.install_time * 10).ToLocalTime().ToString('dd/MM/yyyy HH:mm') } catch { } }
                $listaExt.Add([pscustomobject]@{ Usuario = $u.Name; Navegador = $nav; Perfil = $pf.Name; Id = $ed.Name; Nome = $nome; Versao = $m.version; DaLoja = $daLoja; TodasAsPaginas = $todas; Permissoes = ($sens -join ','); Instalada = $inst; Pasta = $man.DirectoryName })
                $desc = "$nav/$($pf.Name) de $($u.Name); id $($ed.Name); instalada $inst; permissoes: $($sens -join ',')"
                if (-not $daLoja -and ($todas -or $sens.Count -gt 0)) { Achado 'Navegador' 'ALTO' "Extensao FORA DA LOJA com acesso amplo: $nome" $desc $man.DirectoryName }
                elseif (-not $daLoja) { Achado 'Navegador' 'MEDIO' "Extensao fora da loja: $nome" $desc $man.DirectoryName }
                elseif ($todas -and ($sens -match 'webRequest|debugger|nativeMessaging|proxy|cookies|scripting|clipboard')) { Achado 'Navegador' 'MEDIO' "Extensao le/altera todas as paginas: $nome" "$desc; confira se e conhecida (pode ler a pagina do banco)" $man.DirectoryName }
            }
        }
    }
    # Firefox
    foreach ($ff in Get-ChildItem (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory) {
        $ej = Join-Path $ff.FullName 'extensions.json'
        if (-not (Test-Path $ej)) { continue }
        try { $j = Get-Content $ej -Raw | ConvertFrom-Json } catch { continue }
        foreach ($ad in $j.addons) {
            if ($ad.location -eq 'app-builtin' -or $ad.location -eq 'app-system-defaults') { continue }
            $listaExt.Add([pscustomobject]@{ Usuario = $u.Name; Navegador = 'Firefox'; Perfil = $ff.Name; Id = $ad.id; Nome = $ad.defaultLocale.name; Versao = $ad.version; DaLoja = ($ad.signedState -ge 2); TodasAsPaginas = ''; Permissoes = (@($ad.userPermissions.permissions) -join ','); Instalada = ''; Pasta = $ad.path })
            if ($ad.signedState -lt 2 -or $ad.location -ne 'app-profile') { Achado 'Navegador' 'ALTO' "Firefox: extensao nao assinada pela Mozilla/instalada por fora: $($ad.defaultLocale.name)" "$($ad.id); local $($ad.location); $($ad.path)" $ad.path }
        }
    }
}
$listaExt | Export-Csv (Join-Path $Saida 'extensoes_navegador.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
# Extensoes forcadas por politica
foreach ($pk in 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist', 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist') {
    $k = Get-Item $pk
    if ($k) { foreach ($v in $k.GetValueNames()) { Achado 'Navegador' 'ALTO' "Extensao FORCADA por politica ($($pk.Split('\')[-2]))" "$($k.GetValue($v)) - o usuario nao consegue remover; so e normal se a TI da empresa configurou" $pk } }
}
foreach ($r in $raizesReg) {
    foreach ($pk in 'Software\Policies\Google\Chrome\ExtensionInstallForcelist', 'Software\Policies\Microsoft\Edge\ExtensionInstallForcelist') {
        $k = Get-Item (Join-Path $r.P $pk)
        if ($k) { foreach ($v in $k.GetValueNames()) { Achado 'Navegador' 'ALTO' "Extensao FORCADA por politica do usuario" "$($r.N)\$pk = $($k.GetValue($v))" } }
    }
}
# Atalhos dos navegadores adulterados (--load-extension, --proxy-server...)
$locaisLnk = @("$env:ProgramData\Microsoft\Windows\Start Menu", "$env:SystemDrive\Users\Public\Desktop")
foreach ($u in $PerfisUsuario) { $locaisLnk += (Join-Path $u.FullName 'Desktop'), (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu'), (Join-Path $u.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch') }
foreach ($loc in $locaisLnk) {
    foreach ($f in Get-ChildItem $loc -Recurse -Force -File -Filter *.lnk) {
        $l = $sh.CreateShortcut($f.FullName)
        if ($l.TargetPath -match '(?i)chrome|msedge|brave|firefox|opera|vivaldi' -and $l.Arguments -match '(?i)--load-extension|--proxy|--host-resolver|--disable-web-security|--remote-debugging|--user-data-dir') {
            Achado 'Navegador' 'ALTO' "Atalho do navegador ADULTERADO: $($f.Name)" "$($l.TargetPath) $($l.Arguments)" $f.FullName
        }
        if ($l.TargetPath -match '(?i)\\(powershell|cmd|wscript|mshta|rundll32)\.exe$' -and $f.Name -match '(?i)chrome|edge|firefox|banco|itau|bradesco|caixa|santander|sicoob|sicredi') {
            Achado 'Navegador' 'ALTO' "Atalho com nome de navegador/banco que roda $([IO.Path]::GetFileName($l.TargetPath))" "$($l.TargetPath) $($l.Arguments)" $f.FullName
        }
    }
}

# ===========================================================================
# 6. Interceptacao: proxy, hosts, DNS, certificados raiz
# ===========================================================================
Etapa '6/10 Proxy, hosts, DNS e certificados raiz'
foreach ($r in $raizesReg) {
    $is = Get-ItemProperty (Join-Path $r.P 'Software\Microsoft\Windows\CurrentVersion\Internet Settings')
    if (-not $is) { continue }
    if ($is.AutoConfigURL) { Achado 'Interceptacao' 'ALTO' "Proxy automatico (PAC) configurado - $($r.N)" "$($is.AutoConfigURL) - golpe classico: desvia so os sites de banco para uma pagina falsa" }
    if ($is.ProxyEnable -eq 1 -and $is.ProxyServer) { Achado 'Interceptacao' 'ALTO' "Proxy configurado - $($r.N)" "$($is.ProxyServer) (excecoes: $($is.ProxyOverride)); so e normal se a empresa usa proxy" }
}
# WinHTTP: so alerta quando ha um servidor proxy configurado (saida vazia ou "acesso direto" = normal)
$wh = ((netsh winhttp show proxy) -join ' ') -replace '\s+', ' '
if ($wh -match '(?i)proxy server\(s\)\s*:\s*\S|servidor(es)?\s+proxy\s*:\s*\S') { Achado 'Interceptacao' 'MEDIO' 'Proxy do WinHTTP (servicos do Windows)' $wh }
$hosts = "$windir\System32\drivers\etc\hosts"
if (Test-Path $hosts) {
    Copy-Item $hosts (Join-Path $PastaLogs 'hosts.txt') -Force
    foreach ($l in Get-Content $hosts) {
        $t = $l.Trim(); if (-not $t -or $t.StartsWith('#')) { continue }
        if ($t -match '^(127\.0\.0\.1|::1)\s+localhost\s*$') { continue }
        $risco = 'MEDIO'; if ($t -match "(?i)$Bancos") { $risco = 'ALTO' }
        Achado 'Interceptacao' $risco 'Entrada no arquivo hosts' "$t$(if ($risco -eq 'ALTO') { ' - REDIRECIONA SITE DE BANCO' })" $hosts
    }
}
foreach ($d in Get-DnsClientServerAddress -AddressFamily IPv4) {
    foreach ($ip in $d.ServerAddresses) {
        if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)' -or $ip -in @('8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220')) { continue }
        Achado 'Interceptacao' 'MEDIO' "DNS fora do comum em $($d.InterfaceAlias)" "$ip - confira se e o DNS do provedor/da empresa"
    }
}
foreach ($loja in 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\AuthRoot') {
    foreach ($c in Get-ChildItem $loja) {
        if ($c.NotBefore -lt $limite) { continue }
        $risco = 'MEDIO'
        if ($c.Subject -match '(?i)DO_NOT_TRUST|fiddler|charles|burp|mitm|proxy|localhost|test') { $risco = 'ALTO' }
        Achado 'Interceptacao' $risco "Certificado raiz recente em $loja" "$($c.Subject) | emitido $($c.NotBefore.ToString('dd/MM/yyyy')) | impressao $($c.Thumbprint) - um certificado raiz falso permite ler o HTTPS do banco"
    }
}

# ===========================================================================
# 7. Modulo de seguranca dos bancos (Warsaw / GAS Tecnologia)
# ===========================================================================
Etapa '7/10 Modulo de seguranca dos bancos (Warsaw)'
$warsaw = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match '(?i)warsaw|gbplugin|gas tecnologia|core\.exe' -or $_.PathName -match '(?i)warsaw|gbplugin|Topaz OFD' })
if ($warsaw.Count -eq 0) { Achado 'Protecao bancaria' 'INFO' 'Warsaw (modulo de seguranca dos bancos) nao instalado' 'alguns bancos exigem; se estava instalado e sumiu, pode ter sido removido pelo malware' }
foreach ($w in $warsaw) {
    $risco = 'INFO'; if ($w.StartMode -eq 'Disabled' -or $w.State -ne 'Running') { $risco = 'ALTO' }
    Achado 'Protecao bancaria' $risco "Warsaw: $($w.DisplayName)" "estado $($w.State), inicio $($w.StartMode)$(if ($risco -eq 'ALTO') { ' - DESLIGADO: trojans bancarios costumam desativa-lo' })" (Get-CaminhoDoComando $w.PathName)
}

# ===========================================================================
# 8. Windows Defender
# ===========================================================================
Etapa '8/10 Windows Defender'
# Outro antivirus ativo (Avast, AVG, Kaspersky...) desliga o Defender: isso e normal.
# productState: bits 12-15 = 1 -> protecao em tempo real ligada.
$outrosAv = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct |
    Where-Object { $_.displayName -notmatch '(?i)Windows Defender|Microsoft Defender' -and ((([int]$_.productState) -shr 12) -band 0xF) -eq 1 } |
    ForEach-Object { $_.displayName } | Select-Object -Unique)
if ($outrosAv.Count -gt 0) { Achado 'Defender' 'INFO' "Antivirus ativo: $($outrosAv -join ', ')" 'o Windows desliga o Defender quando outro antivirus esta ativo; isso e normal' }
$mp = Get-MpComputerStatus
if ($mp) {
    if (-not $mp.RealTimeProtectionEnabled -and $outrosAv.Count -eq 0) { Achado 'Defender' 'ALTO' 'Protecao em tempo real DESLIGADA e nenhum outro antivirus ativo' "AMServiceEnabled=$($mp.AMServiceEnabled); AntivirusEnabled=$($mp.AntivirusEnabled)" }
    if ($outrosAv.Count -eq 0 -and $mp.AntivirusSignatureLastUpdated -and $mp.AntivirusSignatureLastUpdated -lt $inicio.AddDays(-7)) { Achado 'Defender' 'MEDIO' 'Assinaturas do Defender desatualizadas' "ultima atualizacao: $($mp.AntivirusSignatureLastUpdated)" }
} elseif ($outrosAv.Count -eq 0) { Achado 'Defender' 'ALTO' 'Nenhum antivirus ativo encontrado' 'o Defender nao responde e nao ha outro antivirus registrado no Windows' }
$pref = Get-MpPreference
foreach ($x in @($pref.ExclusionPath)) { if ($x -and $x -notmatch '^N/A') { Achado 'Defender' $(if (Test-Gravavel $x) { 'ALTO' } else { 'MEDIO' }) 'Exclusao de pasta no Defender' $x $x } }
foreach ($x in @($pref.ExclusionProcess)) { if ($x -and $x -notmatch '^N/A') { Achado 'Defender' 'ALTO' 'Exclusao de processo no Defender' $x } }
foreach ($x in @($pref.ExclusionExtension)) { if ($x -and $x -notmatch '^N/A') { Achado 'Defender' 'ALTO' 'Exclusao de extensao no Defender' $x } }
foreach ($p in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection') {
    $k = Get-ItemProperty $p
    foreach ($v in 'DisableAntiSpyware', 'DisableAntiVirus', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableIOAVProtection') {
        if ($k.$v -eq 1) { Achado 'Defender' 'ALTO' "Politica desliga o Defender: $v" $p }
    }
}
$ameacas = @{}; foreach ($t in Get-MpThreat) { $ameacas[$t.ThreatID] = $t.ThreatName }
foreach ($d in Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $limite } | Sort-Object InitialDetectionTime -Descending | Select-Object -First 60) {
    Achado 'Defender' $(if ($d.ActionSuccess) { 'MEDIO' } else { 'ALTO' }) "Deteccao: $($ameacas[$d.ThreatID])" ("$($d.InitialDetectionTime.ToString('dd/MM/yyyy HH:mm')); removido: $($d.ActionSuccess); " + ($d.Resources -join ' | '))
}

# ===========================================================================
# 9. Acesso remoto pelo Windows, contas e logons
# ===========================================================================
Etapa '9/10 RDP, contas, administradores e logons remotos'
$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
if ($ts -and $ts.fDenyTSConnections -eq 0) { Achado 'Acesso remoto' 'MEDIO' 'Area de Trabalho Remota (RDP) LIGADA' 'qualquer um com a senha entra por fora; desligue se nao for usado' }
foreach ($m in Get-LocalGroupMember -SID 'S-1-5-32-544') { Achado 'Contas' 'INFO' "Administrador local: $($m.Name)" "$($m.ObjectClass) / $($m.PrincipalSource)" }
foreach ($u in Get-LocalUser | Where-Object { $_.Enabled }) {
    if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $limite) { Achado 'Contas' 'INFO' "Senha da conta $($u.Name) alterada em $($u.PasswordLastSet.ToString('dd/MM/yyyy'))" '' }
}
if ($ehAdmin) {
    # Filtro no proprio log (rapido): so logons remotos (tipo 10 = RDP, 3 = rede com IP), contas criadas e admins
    $ms = [int64]($inicio - $limite).TotalMilliseconds
    $q = "*[System[TimeCreated[timediff(@SystemTime) <= $ms]] and ((System[EventID=4624] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']) or System[EventID=4720 or EventID=4732])]"
    $eventos = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 5000)
    $rdp = @{}
    foreach ($e in $eventos) {
        $x = [xml]$e.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
        if ($e.Id -eq 4624 -and $dd['LogonType'] -in @('10', '3') -and $dd['IpAddress'] -and $dd['IpAddress'] -notmatch '^(-|::1|127\.|0:0:0)') {
            $k = "$($dd['LogonType'])|$($dd['TargetUserName'])|$($dd['IpAddress'])"
            if (-not $rdp.ContainsKey($k)) { $rdp[$k] = @($e.TimeCreated, $e.TimeCreated, 0) }
            $rdp[$k][2]++; if ($e.TimeCreated -lt $rdp[$k][0]) { $rdp[$k][0] = $e.TimeCreated }; if ($e.TimeCreated -gt $rdp[$k][1]) { $rdp[$k][1] = $e.TimeCreated }
        }
        if ($e.Id -eq 4720) { Achado 'Contas' 'ALTO' "Conta criada: $($dd['TargetUserName'])" "em $($e.TimeCreated.ToString('dd/MM/yyyy HH:mm')) por $($dd['SubjectUserName'])" }
        if ($e.Id -eq 4732 -and $dd['TargetSid'] -eq 'S-1-5-32-544') { Achado 'Contas' 'ALTO' 'Conta adicionada aos Administradores' "$($dd['MemberName']) $($dd['MemberSid']) em $($e.TimeCreated.ToString('dd/MM/yyyy HH:mm')) por $($dd['SubjectUserName'])" }
    }
    foreach ($k in $rdp.Keys) {
        $p = $k.Split('|'); $tipo = $(if ($p[0] -eq '10') { 'RDP' } else { 'rede' })
        Achado 'Acesso remoto' $(if ($p[0] -eq '10') { 'ALTO' } else { 'INFO' }) "Logon remoto ($tipo) de $($p[2]) como $($p[1])" "$($rdp[$k][2]) vez(es), de $($rdp[$k][0].ToString('dd/MM/yyyy HH:mm')) a $($rdp[$k][1].ToString('dd/MM/yyyy HH:mm'))"
    }
    $falhas = @(Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= $ms]]]" -MaxEvents 2000).Count
    if ($falhas -gt 50) { Achado 'Contas' 'MEDIO' "$falhas tentativas de logon com senha errada" 'possivel tentativa de adivinhar senha (forca bruta)' }
    foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $limite } -MaxEvents 300) {
        $x = [xml]$e.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
        $risco = 'INFO'; if (Get-Remoto "$($dd['ServiceName']) $($dd['ImagePath'])") { $risco = 'ALTO' } elseif (Test-Gravavel (Get-CaminhoDoComando $dd['ImagePath'])) { $risco = 'ALTO' }
        Achado 'Inicializacao' $risco "Servico instalado em $($e.TimeCreated.ToString('dd/MM/yyyy HH:mm')): $($dd['ServiceName'])" $dd['ImagePath']
    }
} else { Achado 'Contas' 'INFO' 'Logons e servicos instalados nao lidos' 'rode como administrador para ler o log de seguranca' }

# ===========================================================================
# 10. Programas instalados recentemente e historico do PowerShell
# ===========================================================================
Etapa '10/10 Instalacoes recentes e historico do PowerShell'
foreach ($i in $instalados | Where-Object { $_.Instalado -and $_.Instalado -ge $limite } | Sort-Object Instalado -Descending) {
    if (Get-Remoto ("$($i.Nome) $($i.Local)")) { continue }
    Achado 'Instalacao recente' 'INFO' "$($i.Nome) $($i.Versao)" "instalado em $($i.Instalado.ToString('dd/MM/yyyy')); editor: $($i.Editor)" $i.Local
}
foreach ($u in $PerfisUsuario) {
    $h = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (-not (Test-Path $h)) { continue }
    Copy-Item $h (Join-Path $PastaLogs "powershell_historico_$($u.Name).txt") -Force
    foreach ($l in Get-Content $h | Where-Object { $_ -match '(?i)downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|\biex\b|invoke-expression|-enc|frombase64|start-bitstransfer|certutil|add-mppreference|set-mppreference|new-object net\.webclient' } | Select-Object -Last 30) {
        $risco = 'MEDIO'
        if ($l -match '(?i)\biex\b|invoke-expression|-enc|frombase64|downloadstring|add-mppreference|set-mppreference|certutil') { $risco = 'ALTO' }
        Achado 'Historico' $risco "PowerShell de $($u.Name): comando de download/execucao" $l $h
    }
}

# ===========================================================================
# Relatorio
# ===========================================================================
$ordem = @{ 'ALTO' = 0; 'MEDIO' = 1; 'INFO' = 2 }
$lista = @($Achados | Sort-Object @{ e = { $ordem[$_.Risco] } }, Categoria, Item)
$lista | Export-Csv (Join-Path $Saida 'achados.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'

$Relat = New-Object System.Text.StringBuilder
function L([string]$t = '') { [void]$Relat.AppendLine($t) }
L ('=' * 78)
L " INVESTIGACAO DE FRAUDE BANCARIA / ROUBO DE DADOS - SOMENTE LEITURA"
L " PC: $env:COMPUTERNAME | $($inicio.ToString('dd/MM/yyyy HH:mm')) | administrador: $ehAdmin | janela: $Dias dias"
L ('=' * 78)
foreach ($r in 'ALTO', 'MEDIO', 'INFO') { L ("  {0,-6} {1}" -f $r, @($lista | Where-Object { $_.Risco -eq $r }).Count) }
L
L ' ALTO  = investigar ja. MEDIO = conferir. INFO = contexto.'
L ' "Sem assinatura" nao prova que e malware (ferramentas automotivas e programas'
L ' antigos tambem nao tem), mas todo malware que rouba dados e sem assinatura ou usa'
L ' uma ferramenta legitima de acesso remoto.'
foreach ($r in 'ALTO', 'MEDIO', 'INFO') {
    $g = @($lista | Where-Object { $_.Risco -eq $r })
    if ($g.Count -eq 0) { continue }
    L; L ('-' * 78); L " RISCO $r ($($g.Count))"; L ('-' * 78)
    foreach ($cat in ($g | Select-Object -ExpandProperty Categoria -Unique)) {
        L; L " [$cat]"
        foreach ($a in ($g | Where-Object { $_.Categoria -eq $cat })) {
            L "  * $($a.Item)"
            if ($a.Detalhe) { L "      $($a.Detalhe)" }
            if ($a.Caminho) { L "      -> $($a.Caminho)" }
        }
    }
}
L; L ('=' * 78)
L ' PROXIMOS PASSOS'
L ('=' * 78)
L ' 1. Mantenha o PC DESCONECTADO da rede ate terminar a analise.'
L ' 2. Ferramenta de acesso remoto que a empresa nao usa = o caminho mais provavel do'
L '    golpe. Veja os logs em logs\ (IDs e horarios) e compare com o horario das'
L '    transferencias. Guarde esses arquivos: sao prova para o banco e o boletim.'
L ' 3. Para cada executavel ALTO: envie o SHA256 ou o arquivo ao VirusTotal a partir'
L '    de outro PC, ou rode a Triagem-Seguranca.ps1 -Investigar <nome> para o dossie.'
L ' 4. Nao apague nada antes de copiar as evidencias. Depois, a forma segura de limpar'
L '    um PC usado em fraude bancaria e formatar.'
L ' 5. Troque, de OUTRO aparelho, as senhas do banco, e-mail e certificado digital;'
L '    peca ao banco a revogacao de dispositivos cadastrados e do certificado.'
L
L " Arquivos: $Saida"
L '   achados.csv, processos.csv, programas_instalados.csv, arquivos_terceiros.csv,'
L '   extensoes_navegador.csv, logs\ (logs das ferramentas remotas, hosts, PowerShell)'
$txt = Join-Path $Saida 'relatorio.txt'
[IO.File]::WriteAllText($txt, $Relat.ToString(), (New-Object System.Text.UTF8Encoding $true))
try { Compress-Archive -Path $Saida -DestinationPath "$Saida.zip" -Force } catch { }

Write-Host ''
foreach ($r in 'ALTO', 'MEDIO') {
    $g = @($lista | Where-Object { $_.Risco -eq $r })
    $cor = 'Red'; if ($r -eq 'MEDIO') { $cor = 'Yellow' }
    Write-Host ("RISCO {0}: {1}" -f $r, $g.Count) -ForegroundColor $cor
    foreach ($a in ($g | Select-Object -First 25)) { Write-Host "  [$($a.Categoria)] $($a.Item)" -ForegroundColor $cor }
    if ($g.Count -gt 25) { Write-Host "  ... e mais $($g.Count - 25) (veja o relatorio)" -ForegroundColor $cor }
}
Write-Host ''
Write-Host "Relatorio: $txt" -ForegroundColor Cyan
Write-Host "Tudo junto: $Saida.zip" -ForegroundColor Cyan
Write-Host ("Tempo: {0:N0} s" -f ((Get-Date) - $inicio).TotalSeconds)
