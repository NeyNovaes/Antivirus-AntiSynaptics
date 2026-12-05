// AntiSynaptics - testes do motor.
// As amostras reais sao lidas de dentro do .zip e processadas em memoria: nenhum
// arquivo infectado e gravado em disco (o antivirus o removeria, como deve).
// Uso: Testes.exe [pasta das amostras]   (padrao: .\amostras)
// Sem as amostras, so os testes com arquivos limpos do sistema sao executados.
using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Security.Cryptography;
using AntiSynaptics;

class Testes
{
    // SHA-256 do AnyDesk 9.8.5 original (assinado pela AnyDesk Software GmbH) contido nas duas amostras.
    const string HashOriginal = "B25C0CBF0BF56431A3F1DF99B7BC3BEA4434533A7B4A93A93A51CCE6C2955790";

    static int falhas = 0;
    static void Ok(bool cond, string nome) { Console.WriteLine((cond ? "[OK]    " : "[FALHA] ") + nome); if (!cond) falhas++; }
    static string Hash(byte[] b) { return BitConverter.ToString(SHA256.Create().ComputeHash(b)).Replace("-", ""); }

    static byte[] LerZip(string zip)
    {
        using (ZipArchive z = ZipFile.OpenRead(zip))
        using (Stream s = z.Entries[0].Open())
        { MemoryStream m = new MemoryStream(); s.CopyTo(m); return m.ToArray(); }
    }

    static byte[] Extrair(byte[] infectado, Resultado r)
    {
        MemoryStream o = new MemoryStream();
        Motor.Extrair(new MemoryStream(infectado), r, o);
        return o.ToArray();
    }

    static int IndexOf(byte[] b, byte[] s)
    {
        for (int i = 0; i <= b.Length - s.Length; i++)
        {
            int j = 0;
            for (; j < s.Length; j++) if (b[i + j] != s[j]) break;
            if (j == s.Length) return i;
        }
        return -1;
    }

    static int Main(string[] args)
    {
        string pasta = args.Length > 0 ? args[0] : "amostras";
        string zipMof = Path.Combine(pasta, "mofksys_anydesk.zip");
        string zipSyn = Path.Combine(pasta, "synaptics_anydesk.zip");
        if (File.Exists(zipMof) && File.Exists(zipSyn))
            TestesComAmostras(zipMof, zipSyn);
        else
            Console.WriteLine("[PULADO] amostras nao encontradas em '" + pasta + "' (veja amostras/README.md)");

        Console.WriteLine("--- Arquivos limpos do sistema ---");
        foreach (string p in new[] { @"C:\Windows\notepad.exe", @"C:\Windows\explorer.exe", @"C:\Windows\System32\cmd.exe", @"C:\Windows\regedit.exe" })
            Ok(Motor.AnalisarArquivo(p).Tipo == TipoArquivo.Limpo, "limpo: " + p);
        Ok(Motor.AssinaturaValida(@"C:\Windows\explorer.exe") != null, "WinVerifyTrust: explorer.exe assinado");
        Ok(Motor.AnalisarZip(Path.Combine(Path.GetTempPath(), "nao_existe_" + Guid.NewGuid().ToString("N") + ".zip")).Itens.Count == 0,
           "zip inexistente nao gera deteccao");

        Console.WriteLine(falhas == 0 ? "\nTODOS OS TESTES PASSARAM" : "\n" + falhas + " FALHA(S)");
        return falhas == 0 ? 0 : 1;
    }

    static void TestesComAmostras(string zipMof, string zipSyn)
    {
        byte[] mof = LerZip(zipMof);
        byte[] syn = LerZip(zipSyn);
        string esperado = HashOriginal;
        string tmp = Path.Combine(Path.GetTempPath(), "AntiSynaptics.Testes");
        Directory.CreateDirectory(tmp);

        Console.WriteLine("--- Mofksys ---");
        Resultado r = Motor.Analisar(new MemoryStream(mof));
        Ok(r.Tipo == TipoArquivo.Infectado && r.Familia == "Mofksys", "amostra detectada como Mofksys infectado");
        Ok(r.OffsetOriginal == 211908 && r.TamanhoOriginal == 8682424 && r.Detalhe.Contains("trailer"), "offset/tamanho pelo trailer");
        Ok(Hash(Extrair(mof, r)) == esperado, "original recuperado = AnyDesk assinado");
        byte[] semTrailer = new byte[mof.Length - 25];
        Array.Copy(mof, semTrailer, semTrailer.Length);
        Resultado r2 = Motor.Analisar(new MemoryStream(semTrailer));
        Ok(r2.Detalhe.Contains("assinatura") && Hash(Extrair(semTrailer, r2)) == esperado, "sem trailer: recupera pela assinatura digital");
        byte[] stub = new byte[211908];
        Array.Copy(mof, stub, stub.Length);
        Ok(Motor.Analisar(new MemoryStream(stub)).Tipo == TipoArquivo.Componente, "stub isolado = Componente");

        Console.WriteLine("--- Synaptics ---");
        Resultado s1 = Motor.Analisar(new MemoryStream(syn));
        Ok(s1.Tipo == TipoArquivo.Infectado && s1.Familia == "Synaptics", "amostra detectada como Synaptics infectado (" + s1.Detalhe + ")");
        Ok(s1.OffsetOriginal == 734740 && s1.TamanhoOriginal == 8682424, "EXERESX localizado (offset/tamanho)");
        byte[] orig = Extrair(syn, s1);
        Ok(Hash(orig) == esperado, "original recuperado do EXERESX = AnyDesk assinado");
        Ok(Motor.Analisar(new MemoryStream(orig)).Tipo == TipoArquivo.Limpo, "original recuperado = Limpo");
        byte[] semOrig = (byte[])syn.Clone();
        semOrig[734740] = 0; semOrig[734741] = 0; // EXERESX sem um executavel valido
        Ok(Motor.Analisar(new MemoryStream(semOrig)).Tipo == TipoArquivo.Componente, "Synaptics sem original = Componente (Synaptics.exe)");

        Console.WriteLine("--- Camadas misturadas (Mofksys por fora, Synaptics por dentro) ---");
        // (em memoria: gravar amostras no disco faz o Defender remove-las, como deve)
        MemoryStream mx = new MemoryStream();
        mx.Write(mof, 0, 211908);
        mx.Write(syn, 0, syn.Length);
        mx.Write(BitConverter.GetBytes((uint)syn.Length), 0, 4);
        mx.Write(new byte[21], 0, 21);
        byte[] misto = mx.ToArray();
        Resultado c1 = Motor.Analisar(new MemoryStream(misto));
        byte[] l1 = Extrair(misto, c1);
        Resultado c2 = Motor.Analisar(new MemoryStream(l1));
        byte[] l2 = Extrair(l1, c2);
        Ok(c1.Familia == "Mofksys" && c2.Familia == "Synaptics", "camadas na ordem: " + c1.Familia + " + " + c2.Familia);
        Ok(Hash(l2) == esperado && Motor.Analisar(new MemoryStream(l2)).Tipo == TipoArquivo.Limpo, "resultado final = AnyDesk assinado e limpo");
        // Desinfetar() em disco com o original limpo: nada a fazer, nada gravado
        string limpoDisco = Path.Combine(tmp, "anydesk_limpo.exe");
        File.WriteAllBytes(limpoDisco, l2);
        Ok(Motor.AssinaturaValida(limpoDisco) != null, "assinatura digital do recuperado valida: " + Motor.AssinaturaValida(limpoDisco));
        Ok(Motor.Desinfetar(limpoDisco, limpoDisco + ".out").Count == 0 && !File.Exists(limpoDisco + ".out"), "Desinfetar em arquivo limpo nao grava nada");
        File.Delete(limpoDisco);

        Console.WriteLine("--- Planilha com a macro do Synaptics ---");
        // O proprio virus traz uma planilha .xlsm modelo (recurso XLSM) com a macro.
        byte[] xlsm = new byte[18387];
        Array.Copy(syn, 9434480, xlsm, 0, xlsm.Length);
        try
        {
            Resultado rp = Motor.AnalisarPlanilha(new MemoryStream(xlsm));
            Ok(rp.Tipo == TipoArquivo.Infectado, "macro do Synaptics detectada (" + rp.Detalhe + ")");
            MemoryStream ml = new MemoryStream();
            Motor.LimparPlanilha(new MemoryStream(xlsm), ml);
            byte[] limpa = ml.ToArray();
            Ok(Motor.AnalisarPlanilha(new MemoryStream(limpa)).Tipo == TipoArquivo.Limpo, "planilha limpa sem macro");
            string pl = Path.Combine(tmp, "planilha_limpa.xlsx");
            File.WriteAllBytes(pl, limpa);
            Ok(File.Exists(pl), "planilha limpa gravada em disco sem bloqueio do antivirus: " + pl);
            using (ZipArchive z = new ZipArchive(new MemoryStream(limpa)))
            {
                bool temVba = false; string ct = "", rels = "";
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    if (e.FullName.ToLower().Contains("vba")) temVba = true;
                    if (e.FullName == "[Content_Types].xml") using (var sr = new StreamReader(e.Open())) ct = sr.ReadToEnd();
                    if (e.FullName == "xl/_rels/workbook.xml.rels") using (var sr = new StreamReader(e.Open())) rels = sr.ReadToEnd();
                }
                Ok(!temVba, "nenhuma parte VBA no pacote");
                Ok(ct.Contains("spreadsheetml.sheet.main+xml") && !ct.Contains("macroEnabled") && !ct.Contains("vbaProject"), "[Content_Types] convertido para .xlsx");
                Ok(!rels.Contains("vbaProject") && rels.Contains("worksheets/sheet1.xml"), "relacionamentos sem vbaProject, planilha preservada");
                Ok(z.Entries.Count == 9, "9 partes mantidas (10 - vbaProject.bin): " + z.Entries.Count);
            }
        }
        catch (Exception ex) { Ok(false, "teste de planilha: " + ex.Message); }

        Console.WriteLine("--- Arquivos .zip (as proprias amostras, lidas do disco sem extrair) ---");
        foreach (string zp in new[] { zipMof, zipSyn })
        {
            Motor.ResultadoZip rz = Motor.AnalisarZip(zp);
            Ok(rz.Itens.Count == 1 && !rz.Bloqueado, Path.GetFileName(zp) + ": virus encontrado dentro do zip: " + string.Join("; ", rz.Itens.ToArray()));
            string saidaZip = Path.Combine(tmp, "limpo_" + Path.GetFileName(zp));
            var log = new System.Collections.Generic.List<string>();
            using (FileStream fi = File.OpenRead(zp))
            using (FileStream fo = File.Create(saidaZip))
                Motor.LimparZip(fi, fo, "", 0, log);
            Ok(Motor.AnalisarZip(saidaZip).Itens.Count == 0, "zip refeito sem virus (" + string.Join("; ", log.ToArray()) + ")");
            using (ZipArchive z = ZipFile.OpenRead(saidaZip))
            using (Stream s = z.GetEntry("AnyDesk.exe").Open())
            { MemoryStream m = new MemoryStream(); s.CopyTo(m); Ok(Hash(m.ToArray()) == esperado, "AnyDesk.exe dentro do zip = original assinado"); }
            File.Delete(saidaZip);
        }

        // Zip com: zip interno infectado + exe infectado + Synaptics puro + planilha infectada + texto comum
        MemoryStream mz = new MemoryStream();
        using (ZipArchive z = new ZipArchive(mz, ZipArchiveMode.Create, true))
        {
            Action<string, byte[]> add = (n, d) => { using (Stream s = z.CreateEntry(n).Open()) s.Write(d, 0, d.Length); };
            add("instaladores/interno.zip", File.ReadAllBytes(zipSyn));
            add("instaladores/AnyDesk.exe", mof);
            add("Synaptics.exe", semOrig);
            add("docs/planilha.xlsm", xlsm);
            add("docs/leia.txt", Encoding.UTF8.GetBytes("texto comum"));
        }
        Motor.ResultadoZip rm = new Motor.ResultadoZip();
        Motor.AnalisarZip(new MemoryStream(mz.ToArray()), "", 0, rm);
        Ok(rm.Itens.Count == 4, "zip composto: 4 itens com virus encontrados (incl. dentro do zip interno): " + string.Join("; ", rm.Itens.ToArray()));
        MemoryStream mo = new MemoryStream();
        var logz = new System.Collections.Generic.List<string>();
        Motor.LimparZip(new MemoryStream(mz.ToArray()), mo, "", 0, logz);
        byte[] limpoZ = mo.ToArray();
        Motor.ResultadoZip rl = new Motor.ResultadoZip();
        Motor.AnalisarZip(new MemoryStream(limpoZ), "", 0, rl);
        Ok(rl.Itens.Count == 0, "zip composto refeito sem virus");
        using (ZipArchive z = new ZipArchive(new MemoryStream(limpoZ)))
        {
            Ok(z.GetEntry("Synaptics.exe") == null, "Synaptics.exe puro removido do zip");
            Ok(z.GetEntry("docs/planilha.xlsx") != null && z.GetEntry("docs/planilha.xlsm") == null, "planilha virou .xlsx limpa");
            using (var sr = new StreamReader(z.GetEntry("docs/leia.txt").Open())) Ok(sr.ReadToEnd() == "texto comum", "arquivo comum preservado igual");
            using (Stream s = z.GetEntry("instaladores/AnyDesk.exe").Open())
            { MemoryStream m = new MemoryStream(); s.CopyTo(m); Ok(Hash(m.ToArray()) == esperado, "exe infectado regenerado no zip"); }
        }
        foreach (string l in logz) Console.WriteLine("          " + l);
        try { Directory.Delete(tmp, true); } catch { }
    }
}
