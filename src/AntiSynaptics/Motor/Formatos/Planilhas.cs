// AntiSynaptics - planilhas do Excel com a macro do Synaptics
using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AntiSynaptics
{
    public static partial class Motor
    {
        static readonly byte[][] SigMacro = {
            Encoding.ASCII.GetBytes("\\Synaptics\\Synaptics.exe"),
            Encoding.ASCII.GetBytes("\\~$cache1"),
            Encoding.ASCII.GetBytes("Synaptics.rar")
        };

        // Outras marcas da macro (planilha "Sayfa1", links do Dropbox...): basta encontrar 2.
        static readonly byte[][] SigMacroFraca = {
            Encoding.ASCII.GetBytes("Sayfa1"), Encoding.ASCII.GetBytes("$cache1"), Encoding.ASCII.GetBytes("0BxsMXGf"),
            Encoding.ASCII.GetBytes("Dropbox - Error"), Encoding.ASCII.GetBytes("ALLUSERSPROFILE")
        };

        static string MarcaMacro(byte[] d)
        {
            foreach (byte[] sig in SigMacro)
                if (IndexOf(d, d.Length, sig, 0) >= 0) return Encoding.ASCII.GetString(sig);
            int fracas = 0;
            foreach (byte[] sig in SigMacroFraca)
                if (IndexOf(d, d.Length, sig, 0) >= 0) fracas++;
            return fracas >= 2 ? fracas + " marcas da macro (Sayfa1/~$cache1/Dropbox)" : null;
        }

        // .xls (formato binario antigo, OLE): so deteccao. Nao ha como tirar a macro com seguranca
        // sem o Excel: o usuario abre com macros desativadas e salva como .xlsx.
        public const string FamiliaXls = "Synaptics-Excel-XLS";

        static bool EhParteVba(string nome)
        {
            string f = nome.Replace('\\', '/').ToLowerInvariant();
            return f.EndsWith("/vbaproject.bin") || f.EndsWith("/vbadata.xml") || f.EndsWith("/vbaprojectsignature.bin")
                || f.EndsWith("/vbaprojectsignatureagile.bin") || f.EndsWith("/vbaprojectsignaturev3.bin");
        }

        public static Resultado AnalisarPlanilha(string caminho)
        {
            try
            {
                using (FileStream fs = Abrir(caminho)) return AnalisarPlanilha(fs);
            }
            catch (Exception ex) { return Erro(ex); }
        }

        public static Resultado AnalisarPlanilha(Stream fs)
        {
            Resultado r = new Resultado();
            try
            {
                {
                    byte[] cab = new byte[4];
                    if (LerTudo(fs, cab, 4) < 4) { r.Tipo = TipoArquivo.Limpo; return r; }
                    if (cab[0] == 0xD0 && cab[1] == 0xCF && cab[2] == 0x11 && cab[3] == 0xE0)
                    {
                        if (fs.Length > 64L * 1024 * 1024) { r.Tipo = TipoArquivo.Limpo; return r; }
                        byte[] tudo = new byte[fs.Length];
                        fs.Position = 0;
                        LerTudo(fs, tudo, tudo.Length);
                        string m = MarcaMacro(tudo);
                        if (m == null) { r.Tipo = TipoArquivo.Limpo; return r; }
                        r.Tipo = TipoArquivo.Infectado;
                        r.Familia = FamiliaXls;
                        r.Detalhe = "macro do Synaptics em planilha .xls (" + m + ")";
                        return r;
                    }
                    if (cab[0] != 0x50 || cab[1] != 0x4B) { r.Tipo = TipoArquivo.Limpo; return r; }
                    if (!ZipCompleto(fs)) { r.Tipo = TipoArquivo.Ignorado; r.Detalhe = "planilha incompleta ou corrompida"; return r; }
                    fs.Position = 0;
                    using (ZipArchive z = new ZipArchive(fs, ZipArchiveMode.Read, true))
                    {
                        foreach (ZipArchiveEntry e in z.Entries)
                        {
                            if (!e.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)) continue;
                            if (e.Length > 50 * 1024 * 1024) continue;
                            MemoryStream m = new MemoryStream();
                            using (Stream s = e.Open()) s.CopyTo(m);
                            byte[] d = m.ToArray();
                            string marca = MarcaMacro(d);
                            if (marca != null)
                            {
                                r.Tipo = TipoArquivo.Infectado;
                                r.Familia = "Synaptics-Excel";
                                r.Detalhe = "macro do Synaptics em " + e.FullName + " (" + marca + ")";
                                return r;
                            }
                        }
                    }
                }
                r.Tipo = TipoArquivo.Limpo;
                return r;
            }
            catch (InvalidDataException) { r.Tipo = TipoArquivo.Limpo; return r; } // nao e zip (ex.: protegida por senha)
            catch (Exception ex) { return Erro(ex); }
        }

        // Grava em 'destino' a planilha sem o projeto VBA, como .xlsx normal.
        public static void LimparPlanilha(string origem, string destino)
        {
            using (FileStream fi = Abrir(origem))
            using (FileStream fo = new FileStream(destino, FileMode.Create, FileAccess.Write))
                LimparPlanilha(fi, fo);
        }

        public static void LimparPlanilha(Stream fi, Stream fo)
        {
            const string ctMacro = "application/vnd.ms-excel.sheet.macroEnabled.main+xml";
            const string ctNormal = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
            const string ctModeloMacro = "application/vnd.ms-excel.template.macroEnabled.main+xml";
            const string ctModelo = "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml";
            using (ZipArchive zi = new ZipArchive(fi, ZipArchiveMode.Read, true))
            using (ZipArchive zo = new ZipArchive(fo, ZipArchiveMode.Create, true))
            {
                bool outrosBin = false;
                foreach (ZipArchiveEntry e in zi.Entries)
                    if (!EhParteVba(e.FullName) && e.FullName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)) outrosBin = true;

                foreach (ZipArchiveEntry e in zi.Entries)
                {
                    if (EhParteVba(e.FullName)) continue;
                    ZipArchiveEntry n = zo.CreateEntry(e.FullName, CompressionLevel.Optimal);
                    n.LastWriteTime = e.LastWriteTime;
                    string nome = e.FullName.Replace('\\', '/');
                    bool ct = nome.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase);
                    bool rels = nome.EndsWith(".rels", StringComparison.OrdinalIgnoreCase);
                    if (ct || rels)
                    {
                        string xml;
                        using (StreamReader sr = new StreamReader(e.Open(), Encoding.UTF8)) xml = sr.ReadToEnd();
                        if (ct)
                        {
                            xml = xml.Replace(ctMacro, ctNormal).Replace(ctModeloMacro, ctModelo);
                            xml = Regex.Replace(xml, "<Override[^>]*PartName=\"[^\"]*/vba[^\"]*\"[^>]*/>", "", RegexOptions.IgnoreCase);
                            xml = Regex.Replace(xml, "<Default[^>]*ContentType=\"application/vnd\\.ms-office\\.vbaProject\"[^>]*/>",
                                outrosBin ? "<Default Extension=\"bin\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.printerSettings\"/>" : "",
                                RegexOptions.IgnoreCase);
                        }
                        else
                        {
                            xml = Regex.Replace(xml, "<Relationship[^>]*Type=\"[^\"]*/(vbaProject|vbaProjectSignature[^\"]*|wordVbaData)\"[^>]*/>", "", RegexOptions.IgnoreCase);
                        }
                        using (StreamWriter sw = new StreamWriter(n.Open(), new UTF8Encoding(false))) sw.Write(xml);
                    }
                    else
                    {
                        using (Stream s = e.Open())
                        using (Stream d = n.Open()) s.CopyTo(d);
                    }
                }
            }
        }
    }
}
