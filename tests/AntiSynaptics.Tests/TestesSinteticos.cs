// AntiSynaptics - testes com arquivos SINTETICOS, montados em memoria com o formato de cada virus.
// Nao precisam das amostras reais: o "programa original" e o notepad.exe do proprio Windows.
// Cobrem o que foi incorporado da versao em Python: Synaptics V2 (.EBSS), Nitol, trailer do
// Mofksys, cascata Mofksys -> V2, lpk.dll dentro de zip, planilha .xls e marcas fracas da macro.
using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Collections.Generic;
using AntiSynaptics;

partial class Testes
{
    static byte[] Bytes(string s) { return Encoding.ASCII.GetBytes(s); }
    static byte[] Utf16(string s) { return Encoding.Unicode.GetBytes(s); }

    static byte[] Juntar(params byte[][] partes)
    {
        MemoryStream m = new MemoryStream();
        foreach (byte[] p in partes) m.Write(p, 0, p.Length);
        return m.ToArray();
    }

    // PE minimo (32 bits) com as secoes dadas; cada secao recebe o conteudo indicado.
    // vs = tamanho virtual de cada secao (0 = igual ao conteudo).
    static byte[] PeFalso(string[] nomes, byte[][] conteudos, bool dll, long[] vs)
    {
        const int alinh = 0x200;
        byte[] h = new byte[0x400];
        h[0] = 0x4D; h[1] = 0x5A;
        BitConverter.GetBytes(0x40).CopyTo(h, 0x3C);
        Bytes("PE\0\0").CopyTo(h, 0x40);
        BitConverter.GetBytes((ushort)0x14C).CopyTo(h, 0x44);
        BitConverter.GetBytes((ushort)nomes.Length).CopyTo(h, 0x46);
        BitConverter.GetBytes((ushort)0xE0).CopyTo(h, 0x54);
        BitConverter.GetBytes((ushort)(0x102 | (dll ? 0x2000 : 0))).CopyTo(h, 0x56);
        BitConverter.GetBytes((ushort)0x10B).CopyTo(h, 0x58);
        BitConverter.GetBytes(16).CopyTo(h, 0x58 + 92);           // NumberOfRvaAndSizes
        MemoryStream corpo = new MemoryStream();
        int raw = 0x400;
        for (int i = 0; i < nomes.Length; i++)
        {
            int o = 0x58 + 0xE0 + 40 * i;
            Bytes(nomes[i].PadRight(8, '\0')).CopyTo(h, o);
            int rs = (conteudos[i].Length + alinh - 1) / alinh * alinh;
            long v = (vs != null && vs[i] > 0) ? vs[i] : conteudos[i].Length;
            BitConverter.GetBytes((uint)v).CopyTo(h, o + 8);
            BitConverter.GetBytes((uint)(0x1000 * (i + 1))).CopyTo(h, o + 12);
            BitConverter.GetBytes((uint)rs).CopyTo(h, o + 16);
            BitConverter.GetBytes((uint)raw).CopyTo(h, o + 20);
            byte[] sec = new byte[rs];
            conteudos[i].CopyTo(sec, 0);
            corpo.Write(sec, 0, rs);
            raw += rs;
        }
        return Juntar(h, corpo.ToArray());
    }

    // ---- Mofksys: stub VB6 + 15 KB do worm + hospedeiro + trailer [u32 tamanho][21 bytes]
    static readonly byte[] AssinaturaTrailer = { 0x10, 0x0E, 0x13, 0x68, 0x5A, 0x63, 0x31, 0x2A, 0x2E, 0x8B, 0x64,
                                                 0x6F, 0x28, 0x2F, 0x2F, 0x2C, 0x4A, 0x2E, 0xB2, 0x8F, 0x84 };
    static byte[] StubMofksys()
    {
        byte[] txt = Juntar(Bytes("MSVBVM60.DLL\0mdlJoin\0uExWatch\0"), Utf16("TJprojMain"));
        return PeFalso(new[] { ".text", ".data", ".rsrc" }, new[] { txt, new byte[16], new byte[16] }, false, null);
    }
    static byte[] Ruido(int n, int semente) { byte[] b = new byte[n]; new Random(semente).NextBytes(b); for (int i = 0; i < n; i++) if (b[i] == 0x4D) b[i] = 0; return b; }
    static byte[] InfectarMofksys(byte[] host)
    {
        return Juntar(StubMofksys(), Ruido(15443, host.Length), host, BitConverter.GetBytes((uint)host.Length), AssinaturaTrailer);
    }

    // ---- Synaptics V2: secao .EBSS = XOR(rand() MSVC, semente = tamanho virtual)( zlib(cab + V1) )
    static byte[] Zlib(byte[] d)
    {
        MemoryStream m = new MemoryStream();
        m.WriteByte(0x78); m.WriteByte(0x9C);
        using (DeflateStream z = new DeflateStream(m, CompressionMode.Compress, true)) z.Write(d, 0, d.Length);
        m.Write(new byte[4], 0, 4); // adler32 (nao conferido)
        return m.ToArray();
    }
    static void Xor(byte[] b, uint s)
    {
        for (int i = 0; i < b.Length; i++) { s = unchecked(s * 214013u + 2531011u); b[i] ^= (byte)((s >> 16) & 0xFF); }
    }
    static byte[] CifrarV2(byte[] interno)
    {
        byte[] cab = new byte[0x128];
        BitConverter.GetBytes((uint)interno.Length).CopyTo(cab, 0x124);
        byte[] sec = Zlib(Juntar(cab, interno));
        Xor(sec, (uint)sec.Length);
        byte[] txt = Juntar(Utf16("Synaptics Pointing Device Driver"), new byte[64]);
        return PeFalso(new[] { ".text", ".EBSS" }, new[] { txt, sec }, false, new long[] { 0, sec.Length });
    }

    // ---- Nitol
    static byte[] LpkFalso()
    {
        byte[] dos = Bytes("This program cannot be run in DOS mode");
        byte[] txt = Juntar(Bytes("LpkInitialize\0LpkTabbedTextOut\0"), dos, Bytes("\0"), dos,
                            Utf16("cmd /c %s vb \"%s\" lpk.dll"));
        return PeFalso(new[] { ".text", ".rdata" }, new[] { txt, new byte[16] }, true, null);
    }
    static byte[] BotNitol()
    {
        byte[] txt = Bytes("Transaction Coordinator Service\0StartServiceCtrlDispatcherA\0GET ^&&%$%$^%$#^&**\0");
        return PeFalso(new[] { ".text", ".data" }, new[] { txt, new byte[16] }, false, null);
    }

    static byte[] Desinfetar(byte[] d, List<string> cam)
    {
        try { return Motor.DesinfetarBytes(d, cam); }
        catch (Exception ex) { Console.WriteLine("      excecao: " + ex.Message); return null; }
    }

    static bool Igual(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    static byte[] ZipCom(params KeyValuePair<string, byte[]>[] itens)
    {
        MemoryStream m = new MemoryStream();
        using (ZipArchive z = new ZipArchive(m, ZipArchiveMode.Create, true))
            foreach (KeyValuePair<string, byte[]> it in itens)
                using (Stream s = z.CreateEntry(it.Key).Open()) s.Write(it.Value, 0, it.Value.Length);
        return m.ToArray();
    }
    static KeyValuePair<string, byte[]> Item(string n, byte[] d) { return new KeyValuePair<string, byte[]>(n, d); }

    static void TestesSinteticos()
    {
        Console.WriteLine("--- Arquivos sinteticos (formato de cada virus, montados em memoria) ---");
        byte[] host = File.ReadAllBytes(@"C:\Windows\notepad.exe");
        // Programa com dados proprios no fim (overlay): o Mofksys precisa devolver tudo
        byte[] hostOverlay = Juntar(host, Bytes("DADOS-PROPRIOS-DO-PROGRAMA-NO-FIM"));
        List<string> cam;

        // Mofksys
        byte[] puro = Juntar(StubMofksys(), Ruido(15543, 1), BitConverter.GetBytes(0u), AssinaturaTrailer);
        Resultado r = Motor.Analisar(new MemoryStream(puro));
        Ok(r.Tipo == TipoArquivo.Componente && r.Familia == "Mofksys", "Mofksys puro (trailer com tamanho 0) -> Componente");
        byte[] m1 = InfectarMofksys(hostOverlay);
        r = Motor.Analisar(new MemoryStream(m1));
        Ok(r.Tipo == TipoArquivo.Infectado && r.Detalhe.Contains("trailer"), "Mofksys: tamanho pelo trailer");
        cam = new List<string>();
        Ok(Igual(Desinfetar(m1, cam), hostOverlay), "Mofksys 1 camada: original identico, inclusive o overlay");
        cam = new List<string>();
        Ok(Igual(Desinfetar(InfectarMofksys(InfectarMofksys(InfectarMofksys(host))), cam), host) && cam.Count == 3,
           "Mofksys 3 camadas: original identico (" + cam.Count + " camadas)");

        // Synaptics V2
        byte[] v2 = CifrarV2(host);
        r = Motor.Analisar(new MemoryStream(v2));
        Ok(r.Tipo == TipoArquivo.Infectado && r.Familia == "Synaptics-V2", "Synaptics V2 (.EBSS) detectado: " + r.Familia + " " + r.Detalhe);
        cam = new List<string>();
        Ok(Igual(Desinfetar(v2, cam), host), "Synaptics V2: conteudo decifrado identico");
        cam = new List<string>();
        Ok(Igual(Desinfetar(InfectarMofksys(CifrarV2(InfectarMofksys(host))), cam), host) && cam.Count == 3,
           "cascata Mofksys -> V2 -> Mofksys: original identico (" + string.Join(" + ", cam.ToArray()) + ")");
        byte[] v2Ruim = (byte[])v2.Clone();
        for (int i = 0x600; i < 0x700; i++) v2Ruim[i] ^= 0x5A;
        Ok(Motor.Analisar(new MemoryStream(v2Ruim)).Tipo == TipoArquivo.Limpo, "secao .EBSS corrompida nao gera falso positivo");
        byte[] upx = PeFalso(new[] { "UPX0", "UPX1", ".rsrc" }, new[] { new byte[64], Ruido(8192, 7), new byte[64] }, false, null);
        Ok(Motor.Analisar(new MemoryStream(upx)).Tipo == TipoArquivo.Limpo, "secoes fora do padrao (UPX) sem crypter -> limpo");

        // Nitol
        r = Motor.Analisar(new MemoryStream(LpkFalso()));
        Ok(r.Tipo == TipoArquivo.Componente && r.Familia == "Nitol", "Nitol: lpk.dll falso -> Componente");
        r = Motor.Analisar(new MemoryStream(BotNitol()));
        Ok(r.Tipo == TipoArquivo.Componente && r.Familia == "Nitol", "Nitol: robo DDoS / servico falso -> Componente");
        byte[] soUma = PeFalso(new[] { ".text" }, new[] { Bytes("Transaction Coordinator Service\0") }, false, null);
        Ok(Motor.Analisar(new MemoryStream(soUma)).Tipo == TipoArquivo.Limpo, "Nitol: uma marca so -> limpo");
        foreach (string p in new[] { @"C:\Windows\System32\lpk.dll", @"C:\Windows\System32\usp10.dll", @"C:\Windows\SysWOW64\lpk.dll" })
            if (File.Exists(p)) Ok(Motor.AnalisarArquivo(p).Tipo == TipoArquivo.Limpo, "Nitol: " + p + " verdadeiro -> limpo");
        Ok(Motor.NomeNitol(@"C:\x\LPK.DLL") && Motor.NomeNitol(@"C:\t\hrl1A2B.tmp") && !Motor.NomeNitol(@"C:\x\lpk.dll.bak"),
           "Nitol: nomes varridos (lpk.dll, usp10.dll, hrl*.tmp)");

        // Zip com lpk.dll falso: o lpk.dll sai, o resto fica igual
        byte[] zip = ZipCom(Item("app/programa.exe", host), Item("app/lpk.dll", LpkFalso()), Item("leia.txt", Bytes("ola")));
        Motor.ResultadoZip rz = new Motor.ResultadoZip();
        Motor.AnalisarZip(new MemoryStream(zip), "", 0, rz);
        Ok(rz.Itens.Count == 1 && rz.Itens[0].Contains("lpk.dll"), "zip: lpk.dll do Nitol encontrado");
        MemoryStream zo = new MemoryStream();
        List<string> logz = new List<string>();
        Motor.LimparZip(new MemoryStream(zip), zo, "", 0, logz);
        bool semLpk = true, programaIgual = false;
        using (ZipArchive z = new ZipArchive(new MemoryStream(zo.ToArray()), ZipArchiveMode.Read))
            foreach (ZipArchiveEntry e in z.Entries)
            {
                if (e.FullName.EndsWith("lpk.dll")) semLpk = false;
                if (e.FullName == "app/programa.exe") { MemoryStream m = new MemoryStream(); using (Stream s = e.Open()) s.CopyTo(m); programaIgual = Igual(m.ToArray(), host); }
            }
        Ok(semLpk && programaIgual, "zip refeito: sem o lpk.dll e com o programa intacto");

        // Planilhas
        byte[] ole = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        r = Motor.AnalisarPlanilha(new MemoryStream(Juntar(ole, new byte[512], Bytes("Sayfa1"), new byte[64], Bytes("Dropbox - Error"))));
        Ok(r.Tipo == TipoArquivo.Infectado && r.Familia == Motor.FamiliaXls, ".xls com a macro -> detectado (" + r.Detalhe + ")");
        r = Motor.AnalisarPlanilha(new MemoryStream(Juntar(ole, new byte[512], Bytes("Sayfa1"))));
        Ok(r.Tipo == TipoArquivo.Limpo, ".xls com uma marca so -> limpo");
        byte[] xlsm = ZipCom(Item("[Content_Types].xml", Bytes("<Types/>")), Item("xl/vbaProject.bin", Juntar(Bytes("Sayfa1"), new byte[32], Bytes("ALLUSERSPROFILE"))));
        r = Motor.AnalisarPlanilha(new MemoryStream(xlsm));
        Ok(r.Tipo == TipoArquivo.Infectado, ".xlsm com 2 marcas fracas da macro -> detectado");

        // Agentes de acesso remoto de fraude bancaria (indicadores do caso InfraSync)
        const string pd = @"C:\ProgramData";
        Ok(Motor.AgentePorCaminho(@"C:\ProgramData\InfraSync\bin\infra-sync-agent.exe", pd) != null, "InfraSync: executavel do agente");
        Ok(Motor.AgentePorCaminho(@"C:\Users\User\AppData\Local\Temp\IS-Setup-1.0.46-7015.exe", pd) != null, "InfraSync: instalador no Temp");
        Ok(Motor.AgentePorCaminho(@"C:\ProgramData\InfraSync\config\x.dat", pd) != null, "InfraSync: arquivo na pasta exclusiva");
        Ok(Motor.AgentePorComando("\"C:\\Temp\\renomeado.exe\" -verify-agent -installdir \"C:\\ProgramData\\X\" -allow-unsigned") != null, "InfraSync: renomeado, reconhecido pelos parametros");
        Ok(Motor.AgentePorComando("\"C:\\x\\a.exe\" -connect-daemon -installdir \"C:\\ProgramData\\Y\"") != null, "InfraSync: -connect-daemon");
        Ok(Motor.AgentePorTarefa("InfraSync Agent Recovery") != null && Motor.AgentePorTarefa("InfraSync Agent Maintenance") != null, "InfraSync: tarefas agendadas");
        Ok(Motor.AgentePorDesinstalacao("Infra-Sync Enterprise Agent", "Infra-Sync Enterprise IT") != null, "InfraSync: Programas e Recursos");
        Ok(Motor.AgentePorHash("8f85f57190cce1db7423ab4761f727f7b7f51268a60895e38b03177e9ffd8f03") != null, "InfraSync: SHA-256 do agente");
        Ok(Motor.AgentePorCaminho(@"C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe", pd) == null &&
           Motor.AgentePorCaminho(@"C:\Users\U\Downloads\ISO-Setup.exe", pd) == null &&
           Motor.AgentePorCaminho(@"C:\ProgramData\InfraSyncOutro\a.exe", pd) == null &&
           Motor.AgentePorComando("\"C:\\Program Files\\Google\\Drive\\GoogleDriveFS.exe\" --crash_handler") == null &&
           Motor.AgentePorTarefa("GoogleUpdateTaskMachineUA") == null &&
           Motor.AgentePorDesinstalacao("SyncToy 2.1", "Microsoft") == null, "agentes: sem falso positivo em nomes parecidos");
        Ok(Motor.HtaDePhishing(@"C:\Users\User\Downloads\xls-arq-convertido-v92818-1231.hta") &&
           Motor.HtaDePhishing(@"C:\Users\User\AppData\Local\Temp\a.hta") &&
           !Motor.HtaDePhishing(@"C:\Program Files\App\ajuda.hta") && !Motor.HtaDePhishing(@"C:\Users\User\Downloads\nota.html"),
           ".hta de phishing so nas pastas do usuario");
    }
}
