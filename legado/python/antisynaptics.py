r"""
AntiSynaptics - remove o worm "Synaptics Pointing Device Driver" (XRed) e recupera os
programas originais. Nunca executa nenhum arquivo analisado: apenas le bytes.

Variantes tratadas
  V1  stub Delphi: o executavel original fica intacto no recurso RCDATA "EXERESX".
  V2  stub C++ (secao ".EBSS"): XOR com rand() do MSVC (semente = tamanho da secao)
      + zlib  ->  contem um V1 completo  ->  EXERESX  ->  original.
  Mofksys    worm VB6 (Worm:Win32/Mofksys) que se cola na frente do programa; o hospedeiro
      fica no fim do arquivo, com o tamanho nos 25 bytes finais. Aparece em cascata com o
      Synaptics (Mofksys -> V1 -> Mofksys -> ...): todas as camadas sao desfeitas.
  Worm puro  (ex.: C:\ProgramData\Synaptics\Synaptics.exe): nao ha original, vai p/ quarentena.
  Excel: planilhas .xlsm/.xlsx/.xls com a macro do worm (planilha "Sayfa1", "~$cache1").
  Nitol (DDoS:Win32/Nitol): lpk.dll falso oculto ao lado de executaveis (sequestro de DLL),
      carga hrl*.TMP, servico falso "Distribu??? Transaction Coordinator Service" e
      lpk.dll enfiado dentro de .rar/.zip. Nao ha original: tudo vai para quarentena.

Uso (rode como Administrador):
  python antisynaptics.py                      -> so relatorio: sistema + todos os discos
  python antisynaptics.py D:\pasta E:\         -> so relatorio: sistema + essas pastas
  python antisynaptics.py --limpar [pastas]    -> APLICA a limpeza
Opcoes:
  --sem-sistema   nao verifica/limpa processos, registro e ProgramData
  --quarentena X  pasta da quarentena (padrao <disco>:\\Quarentena_Synaptics)
"""
import ctypes, datetime, io, os, re, shutil, string, struct, subprocess, sys, zipfile, zlib

FROZEN = getattr(sys, 'frozen', False)
INTERATIVO = FROZEN and len(sys.argv) == 1
if INTERATIVO:
    os.system('title AntiSynaptics')
    print('=' * 64)
    print('  AntiSynaptics - remove os virus "Synaptics" e "Nitol" (lpk.dll)')
    print('                  e recupera os programas originais')
    print('=' * 64)
    print('  1 = So VERIFICAR o computador (nao altera nada)')
    print('  2 = Verificar e LIMPAR o computador inteiro')
    print('  3 = Verificar e LIMPAR apenas uma pasta ou pendrive')
    print('  0 = Sair')
    op = input('\nEscolha: ').strip()
    if op == '2':
        sys.argv.append('--limpar')
    elif op == '3':
        pasta = input('Arraste a pasta para esta janela (ou digite o caminho) e tecle Enter:\n> ').strip().strip('"')
        if not os.path.isdir(pasta):
            input(f'Pasta nao encontrada: {pasta}\nEnter para sair'); sys.exit(1)
        sys.argv += ['--limpar', pasta]
    elif op != '1':
        sys.exit(0)

LIMPAR = '--limpar' in sys.argv
SISTEMA = '--sem-sistema' not in sys.argv
QDIR = None          # padrao: <disco do arquivo>:\Quarentena_Synaptics
args = []
it = iter(sys.argv[1:])
for a in it:
    if a == '--quarentena': QDIR = next(it)
    elif not a.startswith('--'): args.append(a)
STAMP = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
QNAME = 'Quarentena_Synaptics'
def qrun_for(path):
    base = QDIR or (os.path.splitdrive(os.path.abspath(path))[0] + '\\' + QNAME)
    return os.path.join(base, STAMP)
QRUN = qrun_for(os.environ.get('SystemDrive', 'C:') + '\\')   # relatorio / ProgramData
QUSED = set()
LOG = []
stats = dict(arquivos=0, infectados=0, recuperados=0, quarentena=0, excel=0, nitol=0, erros=0)

def log(msg):
    print(msg); LOG.append(msg)

# ------------------------------------------------------------------ PE helpers
def pe_info(data):
    if len(data) < 0x40 or data[:2] != b'MZ': return None
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if pe + 0x18 > len(data) or data[pe:pe+4] != b'PE\0\0': return None
    nsec, optsz = struct.unpack_from('<H', data, pe+6)[0], struct.unpack_from('<H', data, pe+20)[0]
    opt = pe + 24
    if opt + 2 > len(data): return None
    magic = struct.unpack_from('<H', data, opt)[0]
    dd = opt + (96 if magic == 0x10b else 112)
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40*i
        if o + 40 > len(data): return None
        name = data[o:o+8].rstrip(b'\0')
        vsz, va, rsz, rp = struct.unpack_from('<IIII', data, o+8)
        secs.append((name, va, vsz, rp, rsz))
    rsrc = struct.unpack_from('<I', data, dd+16)[0] if dd + 20 <= len(data) else 0
    return secs, rsrc

def rva2off(secs, rva):
    for _, va, vsz, rp, rsz in secs:
        if va <= rva < va + max(vsz, rsz): return rva - va + rp
    return None

def find_resource(data, want_name='EXERESX', want_type=10):
    """Devolve bytes do recurso, b'' se existir vazio, None se nao existir."""
    info = pe_info(data)
    if not info or not info[1]: return None
    secs, rsrc = info
    base = rva2off(secs, rsrc)
    if base is None: return None
    u16 = lambda o: struct.unpack_from('<H', data, o)[0]
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]
    def entries(off):
        for i in range(u16(off+12) + u16(off+14)):
            e = off + 16 + 8*i
            nm, tgt = u32(e), u32(e+4)
            if nm & 0x80000000:
                so = base + (nm & 0x7fffffff)
                nm = data[so+2:so+2+u16(so)*2].decode('utf-16le', 'replace')
            yield nm, tgt
    try:
        for t, tt in entries(base):
            if t != want_type or not tt & 0x80000000: continue
            for n, nt in entries(base + (tt & 0x7fffffff)):
                if n != want_name or not nt & 0x80000000: continue
                for _, lt in entries(base + (nt & 0x7fffffff)):
                    d = base + lt
                    off = rva2off(secs, u32(d))
                    if off is None: return b''
                    return data[off:off + u32(d+4)]
    except struct.error:
        return None
    return None

def msvc_xor(buf, seed):
    out = bytearray(buf); s = seed & 0xffffffff
    for i in range(len(out)):
        s = (s * 214013 + 2531011) & 0xffffffff
        out[i] ^= (s >> 16) & 0xff
    return bytes(out)

def is_zlib(b):
    return len(b) >= 2 and b[0] == 0x78 and ((b[0] << 8) | b[1]) % 31 == 0

def unwrap_v2(data):
    """Desfaz o crypter V2. Devolve o worm V1 interno ou None."""
    info = pe_info(data)
    if not info: return None
    std = {b'.text', b'.rdata', b'.data', b'.rsrc', b'.reloc', b'.idata', b'.tls', b'.pdata', b'.bss'}
    cands = [s for s in info[0] if s[0] == b'.EBSS'] + [s for s in info[0] if s[0] not in std and s[0] != b'.EBSS']
    for name, va, vsz, rp, rsz in cands:
        for seed in (vsz, rsz):
            n = min(seed, rsz)
            if n < 16: continue
            if not is_zlib(msvc_xor(data[rp:rp+2], seed)): continue
            try:
                out = zlib.decompress(msvc_xor(data[rp:rp+n], seed))
            except zlib.error:
                continue
            if len(out) >= 0x128:
                a, b, c = (struct.unpack_from('<I', out, x)[0] for x in (0x100, 0x120, 0x124))
                st = 0x128 + a + b
                if out[st:st+2] == b'MZ' and st + c <= len(out):
                    return out[st:st+c]
            i = out.find(b'MZP', 0x128)            # fallback: procura o stub Delphi
            if i >= 0: return out[i:]
    return None

# ------------------------------------------------------------------ Mofksys (VB6)
# Worm:Win32/Mofksys: stub VB6 (secoes .text/.data/.rsrc, MSVBVM60) + ~15 KB cifrados do
# proprio worm + programa hospedeiro + trailer de 25 bytes:
#   [u32 tamanho do hospedeiro][21 bytes de assinatura: 10 0E .. .. B2 8F ..]
# Tamanho 0 = worm puro (sem hospedeiro). Costuma vir em cascata com o Synaptics.
MOF_STR = (b'mdlJoin', b'mdlPE', b'uExWatch', b'TJprojMain', b'ShellIE_WindowRegistered')
def mofksys_stub_end(data):
    """Fim do stub VB6 do Mofksys, ou None se nao for um."""
    info = pe_info(data)
    if not info or [s[0] for s in info[0]] != [b'.text', b'.data', b'.rsrc']: return None
    end = max(rp + rsz for _, _, _, rp, rsz in info[0])
    stub = data[:end]
    if b'MSVBVM60' not in stub.upper() or sum(s in stub for s in MOF_STR) < 2: return None
    return end

def mofksys_trailer_ok(data):
    t = data[-25:]
    return len(t) == 25 and t[4:6] == b'\x10\x0e' and t[22:24] == b'\xb2\x8f'

def unwrap_mofksys(data):
    """Devolve o hospedeiro do Mofksys, b'' se for worm puro, None se nao for Mofksys."""
    end = mofksys_stub_end(data)
    if end is None or len(data) < end + 25 or not mofksys_trailer_ok(data): return None
    n = struct.unpack_from('<I', data, len(data) - 25)[0]
    st = len(data) - 25 - n
    if n == 0: return b''
    if st < end or data[st:st+2] != b'MZ' or not pe_info(data[st:st+n]): return b''
    return data[st:st+n]

SYN_U16 = 'Synaptics Pointing Device Driver'.encode('utf-16le')
def worm_markers(data):
    m = []
    if mofksys_stub_end(data) is not None:
        m.append('mofksys' if mofksys_trailer_ok(data) else 'mofksys-stub')
    if b'EXEVSNX' in data[:0x200000] and b'EXERESX' in data[:0x200000]: m.append('codigo-worm')
    if b'xred.mooo.com' in data[:0x200000] or b'xredline' in data[:0x200000]: m.append('xred')
    if SYN_U16 in data[:0x400000] and b'.EBSS' in data[:0x400]: m.append('crypter-ebss')
    return m

# ------------------------------------------------------------------ Nitol (lpk.dll)
NITOL_RAR = ['cmd /c %s vb "%s" lpk.dll'.encode('utf-16le'),
             '"%s" a -r -ep1"%s" "%s" "%s\\lpk.dll"'.encode('utf-16le')]
def nitol_kind(data):
    """'lpk' = lpk.dll falso (sequestrador), 'bot' = carga/servico DDoS, None = nao e Nitol."""
    if len(data) < 0x40 or data[:2] != b'MZ': return None
    head = data[:4 * 1024 * 1024]
    rar_spread = any(s in head for s in NITOL_RAR)
    lpk_exp = b'LpkInitialize' in head and b'LpkTabbedTextOut' in head
    bot = b'Transaction Coordinator Service' in head and b'StartServiceCtrlDispatcherA' in head
    ddos = b'GET ^&&%$%$^%$#^&**' in head
    embedded = head.count(b'This program cannot be run in DOS mode') >= 2
    info = pe_info(data)
    is_dll = False
    if info:
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        is_dll = bool(struct.unpack_from('<H', data, pe+22)[0] & 0x2000)
    if is_dll and lpk_exp and rar_spread and embedded: return 'lpk'
    if sum((rar_spread, bot, ddos)) >= 2: return 'bot'
    return None

def handle_nitol_file(path, data=None):
    """Arquivo solto do Nitol (lpk.dll falso, hrl*.TMP, executavel do servico). Nao ha original."""
    try:
        if data is None:
            with open(path, 'rb') as f: data = f.read()
    except OSError as e:
        log(f'  [erro leitura] {path}: {e}'); stats['erros'] += 1; return None
    k = nitol_kind(data)
    if not k: return None
    stats['nitol'] += 1
    desc = 'lpk.dll falso (sequestrador de DLL)' if k == 'lpk' else 'robo DDoS / carga do servico falso'
    log(f'[NITOL] {path}  ({desc})')
    if LIMPAR: log(f'    -> quarentena: {quarantine(path)}')
    return k

_RAR = None
def get_rar():
    """rar.exe do WinRAR, mas so depois de conferir que ele e a pasta dele estao limpos
    (rodar um rar.exe infectado, ou com lpk.dll falso ao lado, ativaria o virus)."""
    global _RAR
    if _RAR is not None: return _RAR or None
    _RAR = ''
    cands = [os.path.join(os.environ.get(v, ''), 'WinRAR', 'Rar.exe') for v in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432')]
    for c in cands:
        if not os.path.isfile(c): continue
        try:
            st, _, _ = analyze(open(c, 'rb').read())
        except OSError:
            continue
        if st != 'limpo' or nitol_kind(open(c, 'rb').read()):
            log(f'  [aviso] {c} esta infectado - nao sera usado (limpe-o e rode de novo)'); continue
        d = os.path.dirname(c); ok = True
        for f in os.listdir(d):
            if f.lower() in ('lpk.dll', 'usp10.dll'):
                p = os.path.join(d, f)
                if handle_nitol_file(p) and LIMPAR and not os.path.exists(p): continue
                log(f'  [aviso] {p} ao lado do rar.exe - WinRAR nao sera usado'); ok = False
        if ok:
            _RAR = c; break
    return _RAR or None

def run_rar(args, timeout=600):
    flags = 0x08000000  # CREATE_NO_WINDOW
    return subprocess.run([get_rar()] + args, capture_output=True, timeout=timeout, creationflags=flags)

def handle_archive(path):
    low = path.lower()
    bad = []
    try:
        if low.endswith('.zip'):
            with zipfile.ZipFile(path) as z:
                for it in z.infolist():
                    if os.path.basename(it.filename.replace('\\', '/')).lower() != 'lpk.dll': continue
                    try: k = nitol_kind(z.read(it))
                    except RuntimeError: k = 'senha'
                    if k: bad.append((it.filename, k))
        elif low.endswith('.rar'):
            if get_rar():
                r = run_rar(['lb', '-p-', path], timeout=300)   # sem -idq: ele esconde a listagem
                names = [n for n in r.stdout.decode('mbcs', 'replace').splitlines()
                         if os.path.basename(n.replace('\\', '/')).lower() == 'lpk.dll']
                for n in names:
                    r2 = run_rar(['p', '-inul', '-p-', path, n], timeout=300)
                    k = nitol_kind(r2.stdout) if r2.stdout else 'senha'
                    if k: bad.append((n, k))
            else:
                with open(path, 'rb') as f:
                    if b'lpk.dll' in f.read(256 * 1024 * 1024):
                        stats['nitol'] += 1
                        log(f'[ARQUIVO COMPACTADO COM LPK.DLL] {path}  -> instale o WinRAR para a limpeza automatica')
                return
        else:
            return
    except (zipfile.BadZipFile, subprocess.TimeoutExpired, OSError) as e:
        log(f'  [erro compactado] {path}: {e}'); stats['erros'] += 1; return
    if not bad: return
    stats['nitol'] += 1
    log(f'[NITOL DENTRO DE COMPACTADO] {path}  -> {", ".join(n for n, _ in bad)}')
    if any(k == 'senha' for _, k in bad):
        log('    -> arquivo com senha: remova o lpk.dll manualmente'); return
    if not LIMPAR: return
    q = quarantine(path, copy=True)
    names = [n for n, _ in bad]
    if low.endswith('.zip'):
        tmp = path + '.antisyn_tmp'
        with zipfile.ZipFile(path) as z, zipfile.ZipFile(tmp, 'w', allowZip64=True) as zo:
            zo.comment = z.comment
            for it in z.infolist():
                if it.filename in names: continue
                zo.writestr(it, z.read(it), compress_type=it.compress_type)
        clear_attrs(path); os.replace(tmp, path)
    else:
        clear_attrs(path)
        r = run_rar(['d', '-p-', '-idq', '-y', path] + names)
        if r.returncode != 0:
            log(f'    -> ERRO ao remover do .rar (codigo {r.returncode}); copia original em {q}'); stats['erros'] += 1; return
    log(f'    -> lpk.dll removido do compactado; copia original em {q}')

def analyze(data):
    """-> (status, original|None, camadas). status: limpo | infectado | worm | suspeito"""
    layers, cur = 0, data
    for _ in range(64):                            # ja vimos 12 camadas (Mofksys <-> Synaptics)
        inner = unwrap_v2(cur)
        if inner is not None:
            cur, layers = inner, layers + 1; continue
        inner = unwrap_mofksys(cur)
        if inner == b'':
            return ('worm', None, layers)          # Mofksys puro, sem hospedeiro
        if inner is not None:
            cur, layers = inner, layers + 1; continue
        res = find_resource(cur)
        if res is not None and ('codigo-worm' in worm_markers(cur) or layers or res[:2] == b'MZ'):
            if len(res) >= 2 and res[:2] == b'MZ':
                cur, layers = res, layers + 1; continue
            return ('worm', None, layers)          # EXERESX vazio = worm puro
        break
    if layers:
        if worm_markers(cur): return ('worm', None, layers)
        return ('infectado', cur, layers)
    mk = worm_markers(data)
    if mk: return ('worm' if {'codigo-worm', 'xred', 'mofksys'} & set(mk) else 'suspeito', None, 0)
    return ('limpo', None, 0)

# ------------------------------------------------------------------ quarentena
def quarantine(path, copy=False):
    qr = qrun_for(path); os.makedirs(qr, exist_ok=True); QUSED.add(qr)
    rel = re.sub(r'[:\\/]+', '_', os.path.abspath(path)).strip('_')
    dst = os.path.join(qr, rel + '.virus')
    clear_attrs(path)
    (shutil.copy2 if copy else shutil.move)(path, dst)
    stats['quarentena'] += 1
    return dst

def clear_attrs(path):
    try: ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)
    except Exception: pass

# ------------------------------------------------------------------ arquivos
def handle_exe(path):
    try:
        with open(path, 'rb') as f: data = f.read()
    except OSError as e:
        if getattr(e, 'errno', None) == 22 or getattr(e, 'winerror', None) == 225:
            log(f'[BLOQUEADO PELO ANTIVIRUS] {path}  (o Windows Defender removeu/bloqueou o arquivo; '
                f'para recuperar o original, restaure-o da quarentena do Defender ou adicione esta pasta '
                f'as exclusoes temporariamente)')
            stats['infectados'] += 1
        else:
            log(f'  [erro leitura] {path}: {e}'); stats['erros'] += 1
        return
    stats['arquivos'] += 1
    status, orig, layers = analyze(data)
    if status == 'limpo':
        handle_nitol_file(path, data)
        return
    stats['infectados'] += 1
    if status == 'infectado':
        log(f'[INFECTADO] {path}  ({layers} camada(s); original {len(orig)} bytes)')
        if LIMPAR:
            tmp = path + '.antisyn_tmp'
            with open(tmp, 'wb') as f: f.write(orig)
            q = quarantine(path)
            os.replace(tmp, path)
            stats['recuperados'] += 1
            log(f'    -> original restaurado; infectado em {q}')
    elif status == 'worm':
        log(f'[WORM PURO] {path}  (nao ha programa original dentro)')
        if LIMPAR: log(f'    -> quarentena: {quarantine(path)}')
    else:
        log(f'[SUSPEITO] {path}  (marcas do Synaptics, mas nao foi possivel extrair o original)')
        if LIMPAR: log(f'    -> quarentena: {quarantine(path)}')

EXCEL_SIG = [b'Sayfa1', b'$cache1', b'0BxsMXGf', b'Dropbox - Error', b'ALLUSERSPROFILE']
def handle_excel(path):
    try:
        with open(path, 'rb') as f: data = f.read()
    except Exception: return
    if path.lower().endswith('.xls'):
        if sum(s in data for s in EXCEL_SIG) >= 2:
            stats['excel'] += 1
            log(f'[EXCEL INFECTADO .xls] {path}  -> abra com macros desativadas e salve como .xlsx')
        return
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        vba = [n for n in z.namelist() if n.lower().endswith('vbaproject.bin')]
        if not vba or sum(s in z.read(vba[0]) for s in EXCEL_SIG) < 2: return
    except Exception:
        return
    stats['excel'] += 1
    out = os.path.splitext(path)[0] + '.xlsx'
    if os.path.exists(out) and os.path.abspath(out) != os.path.abspath(path):
        out = os.path.splitext(path)[0] + '_limpo.xlsx'
    log(f'[EXCEL INFECTADO] {path}')
    if not LIMPAR: return
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zo:
        for item in z.infolist():
            n = item.filename
            if n.lower().endswith('vbaproject.bin') or n.lower().startswith('xl/vbaprojectsignature'): continue
            b = z.read(n)
            if n == '[Content_Types].xml':
                b = b.replace(b'application/vnd.ms-excel.sheet.macroEnabled.main+xml',
                              b'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml')
                b = re.sub(rb'<Default Extension="bin" ContentType="application/vnd\.ms-office\.vbaProject"\s*/>', b'', b)
                b = re.sub(rb'<Override PartName="/xl/vbaProject\.bin"[^>]*/>', b'', b)
            elif n == 'xl/_rels/workbook.xml.rels':
                b = re.sub(rb'<Relationship [^>]*vbaProject[^>]*/>', b'', b)
            elif n == 'xl/workbook.xml':
                b = re.sub(rb'\scodeName="[^"]*"', b'', b)
            elif n.startswith('xl/worksheets/sheet') and n.endswith('.xml'):
                b = re.sub(rb'\scodeName="[^"]*"', b'', b)
            zo.writestr(item, b)
    q = quarantine(path)
    with open(out, 'wb') as f: f.write(buf.getvalue())
    log(f'    -> macro removida, salvo como {out}; original em {q}')

def handle_cache(p):
    """._cache_X.exe = copia do original que o worm extraiu ao rodar X.exe.
    Se X.exe nao existe mais, o cache e a UNICA copia do programa: restaura como X.exe."""
    try:
        with open(p, 'rb') as f: data = f.read()
    except OSError as e:
        log(f'  [erro leitura] {p}: {e}'); stats['erros'] += 1; return
    stats['arquivos'] += 1
    status, orig, layers = analyze(data)
    if status in ('worm', 'suspeito'):
        handle_exe(p); return
    if status == 'infectado':
        data = orig
    stats['infectados'] += 1
    sib = os.path.join(os.path.dirname(p), os.path.basename(p)[len('._cache_'):])
    if not os.path.exists(sib):
        log(f'[CACHE DO WORM] {p}  -> {os.path.basename(sib)} NAO existe; o cache e a unica copia do original')
        if LIMPAR:
            with open(sib, 'wb') as f: f.write(data)
            shutil.copystat(p, sib); clear_attrs(sib)
            q = quarantine(p)
            stats['recuperados'] += 1
            log(f'    -> restaurado como {sib}; cache em {q}')
    else:
        log(f'[CACHE DO WORM] {p}  (copia oculta redundante)')
        if LIMPAR: log(f'    -> quarentena: {quarantine(p)}')

def scan_tree(root):
    log(f'\n=== Verificando {root}')
    skip = {r'c:\windows\winsxs'}
    if QDIR: skip.add(os.path.abspath(QDIR).lower())
    def walk_err(e):
        log(f'  [pasta inacessivel] {getattr(e, "filename", "")}: {e}'); stats['erros'] += 1
    for dp, dns, fns in os.walk(root, onerror=walk_err):
        dns[:] = [d for d in dns if os.path.join(dp, d).lower() not in skip and d != QNAME
                  and d.lower() not in ('system volume information',)]
        for fn in fns:
            p = os.path.join(dp, fn); low = fn.lower()
            try:
                if low.startswith('._cache_') and low.endswith('.exe'):
                    handle_cache(p)
                elif low.endswith(('.exe', '.scr', '.com')):
                    handle_exe(p)
                elif low.endswith(('.xlsm', '.xlsx', '.xls')):
                    if os.path.getsize(p) < 64 * 1024 * 1024: handle_excel(p)
                elif low in ('lpk.dll', 'usp10.dll') or (low.startswith('hrl') and low.endswith('.tmp')):
                    handle_nitol_file(p)
                elif low.endswith(('.zip', '.rar')):
                    handle_archive(p)
                elif low == 'autorun.inf' and os.path.dirname(p).rstrip('\\').endswith(':'):
                    txt = open(p, 'rb').read(4096)
                    if b'Synaptics' in txt or b'._cache_' in txt:
                        log(f'[AUTORUN DO WORM] {p}')
                        if LIMPAR: log(f'    -> quarentena: {quarantine(p)}')
            except Exception as e:
                log(f'  [erro] {p}: {e}'); stats['erros'] += 1

# ------------------------------------------------------------------ sistema
def ps(cmd):
    r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', cmd],
                       capture_output=True, text=True, encoding='utf-8', errors='replace')
    return r.stdout

def file_is_worm(p):
    try:
        with open(p, 'rb') as f: data = f.read()
    except Exception: return False
    st, _, _ = analyze(data)
    return st in ('worm', 'infectado', 'suspeito') or bool(nitol_kind(data))

_bad_cache = {}
def file_is_bad(p):
    k = os.path.normcase(p)
    if k not in _bad_cache: _bad_cache[k] = file_is_worm(p)
    return _bad_cache[k]

# ------------------------------------------------------------------ Mofksys no sistema
# SIDs fixos: "Todos"/"SISTEMA"/"Administradores" mudam conforme o idioma do Windows.
SID_TODOS, SID_SISTEMA, SID_ADMINS = '*S-1-1-0', '*S-1-5-18', '*S-1-5-32-544'
WINDIR = os.environ.get('WINDIR', r'C:\Windows')
RES_DIR = os.path.join(WINDIR, 'Resources')     # nao existe nenhum .exe legitimo aqui
RES_TAG = '\\windows\\resources\\'

def run_quiet(cmd, timeout=120):
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as e:
        log(f'    -> falha ao executar {cmd[0]}: {e}')

def points_to_resources(text):
    t = os.path.expandvars(str(text or '')).lower().replace('/', '\\')
    return RES_TAG in t or t.startswith(RES_DIR.lower() + '\\')

def take_ownership(p):
    run_quiet(['takeown', '/f', p, '/a'])
    run_quiet(['icacls', p, '/grant', f'{SID_ADMINS}:F'])

def deny_exec(p):
    r = run_quiet(['icacls', p, '/deny', f'{SID_TODOS}:(X)', f'{SID_SISTEMA}:(X)'])
    if r is None or r.returncode != 0:            # sem permissao para mudar a ACL: assume a posse antes
        take_ownership(p)
        r = run_quiet(['icacls', p, '/deny', f'{SID_TODOS}:(X)', f'{SID_SISTEMA}:(X)'])
    return r is not None and r.returncode == 0

def mofksys_system():
    """Executaveis do Mofksys em C:\\Windows\\Resources (explorer.exe/svchost.exe falsos) e
    toda a persistencia que aponta para eles. Ordem obrigatoria por causa do watchdog
    (um processo reabre o outro): bloquear execucao pela ACL -> matar -> posse -> quarentena."""
    log(f'\n=== Sistema: Mofksys em {RES_DIR}')
    exes = []
    if os.path.isdir(RES_DIR):
        for dp, _, fns in os.walk(RES_DIR):
            exes += [os.path.join(dp, f) for f in fns if f.lower().endswith(('.exe', '.com', '.scr'))]
    procs = []
    for line in ps('Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)|$($_.ExecutablePath)" }').splitlines():
        pid, _, exe = line.partition('|')
        if exe and points_to_resources(exe):
            procs.append((pid.strip(), exe))
            if os.path.normcase(exe) not in map(os.path.normcase, exes): exes.append(exe)
    for p in exes: log(f'[MOFKSYS] {p}')
    for pid, exe in procs: log(f'[PROCESSO DO MOFKSYS] PID {pid}  {exe}')
    if exes:
        stats['infectados'] += len(exes)
    if LIMPAR and exes:
        for p in exes:                            # 1) ninguem consegue reabrir esses .exe
            log(f'    -> execucao bloqueada: {p}' if deny_exec(p) else f'    -> NAO foi possivel bloquear a execucao: {p}')
        for pid, exe in procs:                    # 2) agora o watchdog nao tem o que reabrir
            run_quiet(['taskkill', '/F', '/PID', pid])
        for _ in range(2):                        # segunda passada pega o que tiver reaberto antes da ACL valer
            for line in ps('Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)|$($_.ExecutablePath)" }').splitlines():
                pid, _, exe = line.partition('|')
                if exe and points_to_resources(exe): run_quiet(['taskkill', '/F', '/PID', pid.strip()])
        if procs: log(f'    -> {len(procs)} processo(s) finalizado(s)')
        for p in exes:                            # 3) posse, atributos e quarentena (a ACL de bloqueio fica)
            if not os.path.exists(p): continue
            take_ownership(p); clear_attrs(p)
            try: log(f'    -> quarentena: {quarantine(p)}')
            except OSError as e:
                log(f'    -> nao foi possivel mover {p}: {e} (a execucao continua bloqueada; reinicie e rode de novo)')
                stats['erros'] += 1

    log('\n=== Sistema: servicos e tarefas agendadas apontando para Windows\\Resources')
    for line in ps('Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name)|$($_.PathName)" }').splitlines():
        name, _, cmd = line.partition('|')
        if not points_to_resources(cmd): continue
        log(f'[SERVICO DO MOFKSYS] {name}  {cmd}')
        if LIMPAR:
            run_quiet(['sc', 'stop', name])
            r = run_quiet(['sc', 'delete', name])
            log(f'    -> servico {"removido" if r and r.returncode == 0 else "NAO removido"}')
    tasks = ps('Get-ScheduledTask | ForEach-Object { $t = $_; foreach ($a in $t.Actions) { '
               '"$($t.TaskPath)|$($t.TaskName)|$($a.Execute) $($a.Arguments)" } }')
    for line in tasks.splitlines():
        parts = line.split('|', 2)
        if len(parts) < 3 or not points_to_resources(parts[2]): continue
        tn = parts[0] + parts[1]
        log(f'[TAREFA DO MOFKSYS] {tn}  {parts[2].strip()}')
        if LIMPAR:
            r = run_quiet(['schtasks', '/delete', '/tn', tn, '/f'])
            log(f'    -> tarefa {"removida" if r and r.returncode == 0 else "NAO removida"}')

    log('\n=== Sistema: Windows Defender desativado por politica')
    import winreg
    pol = r'SOFTWARE\Policies\Microsoft\Windows Defender'
    # so os valores que DESLIGAM a protecao; o resto da politica pode ser legitimo (GPO da empresa)
    for sub, names in ((pol, ('DisableAntiSpyware', 'DisableAntiVirus', 'DisableRoutinelyTakingAction')),
                       (pol + r'\Real-Time Protection', ('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring',
                        'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection'))):
        try: k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        except OSError: continue
        for n in names:
            try: v, _ = winreg.QueryValueEx(k, n)
            except OSError: continue
            if v != 1: continue
            log(f'[DEFENDER DESATIVADO] HKLM\\{sub}\\{n} = {v}')
            if LIMPAR:
                try: winreg.DeleteValue(k, n); log('    -> removido')
                except OSError as e: log(f'    -> NAO removido: {e}')
        winreg.CloseKey(k)
    for svc, default in (('WinDefend', 2), ('wscsvc', 2), ('SecurityHealthService', 3)):
        sub = rf'SYSTEM\CurrentControlSet\Services\{svc}'
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ)
            v, _ = winreg.QueryValueEx(k, 'Start'); winreg.CloseKey(k)
        except OSError:
            continue
        if v != 4: continue
        log(f'[DEFENDER DESATIVADO] servico {svc} com Start = 4 (desativado)')
        if not LIMPAR: continue
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(k, 'Start', 0, winreg.REG_DWORD, default); winreg.CloseKey(k)
            log(f'    -> Start = {default} (padrao do Windows); vale apos reiniciar')
        except OSError as e:
            log(f'    -> NAO alterado ({e}); reative em Seguranca do Windows ou pela Verificacao Offline')

# Servicos de terceiros que reabrem .exe infectados (ex.: DXPSvc -> Bosch\DXP\DXP.exe) desfariam a
# limpeza no meio. Eles sao parados antes e religados no fim, se o executavel ficou limpo.
PAUSED = []
def pause_infected_services():
    log('\n=== Sistema: servicos que executam programas infectados')
    svcs = {}
    for line in ps('Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name)|$($_.State)|$($_.ProcessId)|$($_.PathName)" }').splitlines():
        parts = line.split('|', 3)
        if len(parts) == 4: svcs[parts[0]] = parts
    procs = {}
    for line in ps('Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)|$($_.ParentProcessId)|$($_.ExecutablePath)" }').splitlines():
        parts = line.split('|', 2)
        if len(parts) == 3: procs[parts[0]] = parts
    def exe_of(cmd):
        m = re.match(r'\s*"?([^"]+?\.exe)', cmd or '', re.I)
        return os.path.expandvars(m.group(1)) if m else ''
    def third_party(exe):
        return exe and os.path.isfile(exe) and not exe.lower().startswith(WINDIR.lower() + '\\')
    bad_parents = set()
    for pid, ppid, exe in procs.values():
        if third_party(exe) and file_is_bad(exe): bad_parents.add(ppid)
    for name, state, spid, cmd in svcs.values():
        if state != 'Running' or points_to_resources(cmd): continue
        exe = exe_of(cmd)
        if not third_party(exe): continue
        own = file_is_bad(exe)
        if not own and spid not in bad_parents: continue
        why = 'executavel do servico infectado' if own else 'o servico abriu um programa infectado'
        log(f'[SERVICO REABRE VIRUS] {name}  {exe}  ({why})')
        if LIMPAR:
            r = run_quiet(['sc', 'stop', name])
            if r and r.returncode == 0:
                PAUSED.append((name, exe)); log('    -> parado durante a limpeza (sera religado no fim)')
            else:
                log('    -> NAO foi possivel parar')

def resume_services():
    if not PAUSED: return
    log('\n=== Sistema: religando servicos pausados')
    for name, exe in PAUSED:
        if file_is_worm(exe) or not os.path.isfile(exe):
            log(f'[ATENCAO] {name} NAO religado: {exe} continua infectado ou nao existe'); continue
        r = run_quiet(['sc', 'start', name])
        log(f'    -> {name} {"religado" if r and r.returncode == 0 else "NAO religou (inicie manualmente)"}')

def system_clean():
    mofksys_system()
    pause_infected_services()
    log('\n=== Sistema: servicos falsos do Nitol ("Distribu... Transaction Coordinator Service")')
    rows = ps('Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name)|$($_.DisplayName)|$($_.State)|$($_.PathName)" }')
    for line in rows.splitlines():
        parts = line.split('|', 3)
        if len(parts) < 4: continue
        name, disp, state, cmd = parts
        m = re.match(r'\s*"?([^"]+?\.exe)', cmd, re.I)
        exe = os.path.expandvars(m.group(1)) if m else ''
        fake_name = re.match(r'^Distribu\w+\s+Transaction Coordinator Service', disp or '', re.I)
        if not fake_name and (not exe or 'svchost.exe' in exe.lower()): continue
        if not exe or not os.path.isfile(exe):
            if fake_name: log(f'[SERVICO SUSPEITO] {name} "{disp}"  (executavel nao encontrado: {cmd})')
            continue
        if fake_name or os.path.getsize(exe) < 8 * 1024 * 1024:
            try: data = open(exe, 'rb').read()
            except OSError: continue
            if not nitol_kind(data):
                if fake_name: log(f'[SERVICO SUSPEITO] {name} "{disp}"  {exe}  (nome falso, conteudo nao reconhecido - nao alterado)')
                continue
            stats['nitol'] += 1
            log(f'[SERVICO DO NITOL] {name} "{disp}"  estado={state}  {exe}')
            if LIMPAR:
                subprocess.run(['sc', 'stop', name], capture_output=True)
                subprocess.run(['taskkill', '/F', '/IM', os.path.basename(exe)], capture_output=True)
                r = subprocess.run(['sc', 'delete', name], capture_output=True)
                log(f'    -> servico {"removido" if r.returncode == 0 else "NAO removido (rode como Administrador)"}')
                try: log(f'    -> quarentena: {quarantine(exe)}')
                except OSError as e: log(f'    -> nao foi possivel mover {exe}: {e} (reinicie e rode de novo)')

    log('\n=== Sistema: processos')
    rows = ps('Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId)|$($_.ExecutablePath)" }')
    worm_paths = set()
    for line in rows.splitlines():
        pid, _, exe = line.partition('|')
        if not exe or not os.path.isfile(exe): continue
        low = exe.lower()
        if low.startswith(r'c:\windows') and not low.endswith('.tmp'):
            try:
                if os.path.getsize(exe) > 8 * 1024 * 1024 or not nitol_kind(open(exe, 'rb').read()): continue
            except OSError: continue
        if '._cache_' in low or file_is_bad(exe):
            log(f'[PROCESSO DO VIRUS] PID {pid}  {exe}')
            worm_paths.add(exe)
            if LIMPAR:
                subprocess.run(['taskkill', '/F', '/PID', pid], capture_output=True)
                log('    -> finalizado')

    log('\n=== Sistema: arquivos temporarios do Nitol (hrl*.tmp)')
    temps = {os.environ.get('TEMP', ''), os.path.join(os.environ.get('WINDIR', r'C:\Windows'), 'Temp')}
    users = os.path.join(os.environ.get('SystemDrive', 'C:') + '\\', 'Users')
    if os.path.isdir(users):
        for u in os.listdir(users):
            temps.add(os.path.join(users, u, 'AppData', 'Local', 'Temp'))
    for t in temps:
        if not t or not os.path.isdir(t): continue
        try: names = os.listdir(t)
        except OSError: continue
        for f in names:
            if f.lower().startswith('hrl') and f.lower().endswith('.tmp'):
                handle_nitol_file(os.path.join(t, f))

    log('\n=== Sistema: inicializacao automatica (Run / RunOnce)')
    import winreg
    for hive, hn in ((winreg.HKEY_CURRENT_USER, 'HKCU'), (winreg.HKEY_LOCAL_MACHINE, 'HKLM')):
        for sub in (rf'Software\{w}Microsoft\Windows\CurrentVersion\{r}'
                    for w in ('', 'WOW6432Node\\') for r in ('Run', 'RunOnce')):
            try: k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
            except OSError: continue
            i, todel = 0, []
            while True:
                try: name, val, _ = winreg.EnumValue(k, i)
                except OSError: break
                i += 1
                m = re.match(r'\s*"?([^"]+?\.exe)', str(val), re.I)
                target = os.path.expandvars(m.group(1)) if m else ''
                bad = (name == 'Synaptics Pointing Device Driver' and 'programdata' in str(val).lower()) \
                      or points_to_resources(val)          # Mofksys
                if bad or (target and os.path.isfile(target) and file_is_worm(target)):
                    log(f'[REGISTRO] {hn}\\{sub}  "{name}" = {val}')
                    todel.append(name)
            for name in todel:
                if LIMPAR:
                    winreg.DeleteValue(k, name); log(f'    -> removido "{name}"')
            winreg.CloseKey(k)

    log('\n=== Sistema: pasta do worm')
    for base in {os.environ.get('ProgramData', r'C:\ProgramData'), os.environ.get('ALLUSERSPROFILE', r'C:\ProgramData')}:
        d = os.path.join(base, 'Synaptics')
        if not os.path.isdir(d): continue
        exe = os.path.join(d, 'Synaptics.exe')
        if os.path.isfile(exe) and not file_is_worm(exe):
            log(f'[ok] {d} existe mas Synaptics.exe nao parece ser o worm - mantido'); continue
        log(f'[PASTA DO WORM] {d}  -> {os.listdir(d)}')
        if LIMPAR:
            os.makedirs(QRUN, exist_ok=True)
            for root, dirs, files in os.walk(d):
                for f in files: clear_attrs(os.path.join(root, f))
            dst = os.path.join(QRUN, 'ProgramData_Synaptics.virus')
            shutil.move(d, dst); stats['quarentena'] += 1
            log(f'    -> movida para {dst}')

    log('\n=== Sistema: seguranca de macros do Excel')
    try:
        ok = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Office')
        vers = []; i = 0
        while True:
            try: vers.append(winreg.EnumKey(ok, i)); i += 1
            except OSError: break
        for v in vers:
            sub = rf'Software\Microsoft\Office\{v}\Excel\Security'
            try: k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
            except OSError: continue
            for name, safe in (('VBAWarnings', 2), ('AccessVBOM', 0)):
                try: val, _ = winreg.QueryValueEx(k, name)
                except OSError: continue
                if (name == 'VBAWarnings' and val == 1) or (name == 'AccessVBOM' and val == 1):
                    log(f'[EXCEL INSEGURO] HKCU\\{sub}\\{name} = {val} (macros liberadas)')
                    if LIMPAR:
                        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, safe); log(f'    -> ajustado para {safe}')
            winreg.CloseKey(k)
    except OSError:
        pass
    return worm_paths

# ------------------------------------------------------------------ main
def main():
    try: admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception: admin = False
    if FROZEN:   # o worm infecta qualquer .exe, inclusive este
        try:
            with open(sys.executable, 'rb') as f: me = f.read()
            st, _, _ = analyze(me)
        except Exception:
            st = 'limpo'
        if st != 'limpo':
            print('\n!!! ESTA COPIA DO AntiSynaptics.exe FOI INFECTADA PELO VIRUS !!!')
            print('Apague-a e use uma copia limpa (confira o SHA256 no arquivo LEIA-ME).')
            if INTERATIVO: input('\nEnter para sair')
            sys.exit(2)
    log(f'AntiSynaptics  {STAMP}  modo={"LIMPEZA" if LIMPAR else "SOMENTE RELATORIO"}  admin={bool(admin)}')
    if not admin: log('AVISO: execute como Administrador para limpar processos, ProgramData e HKLM.')
    if SISTEMA:
        system_clean()
    roots = args or [f'{c}:\\' for c in string.ascii_uppercase if os.path.exists(f'{c}:\\')
                     and ctypes.windll.kernel32.GetDriveTypeW(f'{c}:\\') in (2, 3)]
    try:
        for r in roots:
            scan_tree(r)
    finally:
        resume_services()        # religa mesmo se a varredura for interrompida
    log('\n=== Resumo')
    log(f"executaveis lidos: {stats['arquivos']}   ameacas: {stats['infectados']}   "
        f"originais recuperados: {stats['recuperados']}   excel: {stats['excel']}   "
        f"nitol (lpk.dll): {stats['nitol']}   em quarentena: {stats['quarentena']}   erros: {stats['erros']}")
    if not LIMPAR and (stats['infectados'] or stats['excel'] or stats['nitol']):
        log('Nada foi alterado. Rode novamente com --limpar para aplicar.')
    if LIMPAR:
        for q in sorted(QUSED) or [QRUN]: log(f'Quarentena: {q}')
    if LIMPAR or stats['infectados'] or stats['nitol']:
        os.makedirs(QRUN, exist_ok=True)
        with open(os.path.join(QRUN, 'relatorio.txt'), 'w', encoding='utf-8') as f:
            f.write('\n'.join(LOG))

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nInterrompido.')
    except Exception as e:
        import traceback; traceback.print_exc()
    if INTERATIVO:
        if LIMPAR or stats['infectados'] or stats['nitol']:
            print(f'\nRelatorio salvo em: {os.path.join(QRUN, "relatorio.txt")}')
        input('\nTecle Enter para fechar...')

