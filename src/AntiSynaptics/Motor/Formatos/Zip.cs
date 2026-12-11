// AntiSynaptics - arquivos .zip, processados inteiramente em memoria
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
        public const long MaxEntradaZip = 512L * 1024 * 1024;
        const int MaxNivelZip = 3;

        static string ExtDe(string nome) { return Path.GetExtension(nome).ToLowerInvariant(); }

        static bool ExtExe(string ext) { return ext == ".exe" || ext == ".scr"; }

        static bool ExtPlanilha(string ext) { return ext == ".xlsm" || ext == ".xlsx" || ext == ".xltm"; }

        static bool ExtRelevanteZip(string ext) { return ExtExe(ext) || ExtPlanilha(ext) || ext == ".zip"; }

        // Um zip valido termina com o registro "fim do diretorio central" (PK 05 06) nos ultimos
        // 64 KB + 22 bytes. Sem ele, a biblioteca de zip do .NET Framework procura o registro
        // voltando pelo arquivo INTEIRO (minutos em zips de varios GB). Conferimos antes.
        public static bool ZipCompleto(Stream st)
        {
            long len = st.Length;
            if (len < 22) return false;
            int n = (int)Math.Min(len, 65535 + 22);
            byte[] b = new byte[n];
            st.Position = len - n;
            int lidos = LerTudo(st, b, n);
            st.Position = 0;
            for (int i = lidos - 22; i >= 0; i--)
                if (b[i] == 0x50 && b[i + 1] == 0x4B && b[i + 2] == 0x05 && b[i + 3] == 0x06) return true;
            return false;
        }

        static byte[] LerEntrada(ZipArchiveEntry e)
        {
            MemoryStream m = new MemoryStream((int)Math.Min(e.Length, int.MaxValue));
            using (Stream s = e.Open()) s.CopyTo(m);
            return m.ToArray();
        }

        public class ResultadoZip
        {
            public List<string> Itens = new List<string>();  // itens infectados encontrados
            public List<string> Ilegiveis = new List<string>(); // itens que nao puderam ser lidos
            public bool Bloqueado;                              // o antivirus bloqueou o zip
            public string Erro = "";
        }

        public static ResultadoZip AnalisarZip(string caminho)
        {
            ResultadoZip rz = new ResultadoZip();
            try
            {
                using (FileStream fs = Abrir(caminho)) AnalisarZip(fs, "", 0, rz);
            }
            catch (Exception ex)
            {
                if (BloqueioAntivirus(ex)) rz.Bloqueado = true;
                rz.Erro = ex.Message;
            }
            return rz;
        }

        public static void AnalisarZip(Stream st, string prefixo, int nivel, ResultadoZip rz)
        {
            ZipArchive z;
            if (!ZipCompleto(st))
            {
                rz.Ilegiveis.Add(prefixo + "(zip incompleto ou corrompido: o indice do final do arquivo nao existe)");
                return;
            }
            try { z = new ZipArchive(st, ZipArchiveMode.Read, true); }
            catch (InvalidDataException) { return; } // nao e um zip valido
            using (z)
            {
                foreach (ZipArchiveEntry e in z.Entries)
                {
                    string ext = ExtDe(e.FullName);
                    bool nitol = NomeNitol(e.FullName);   // lpk.dll falso enfiado no pacote
                    if (!ExtRelevanteZip(ext) && !nitol) continue;
                    string nome = prefixo + e.FullName;
                    if (e.Length > MaxEntradaZip) { rz.Ilegiveis.Add(nome + " (grande demais para analisar)"); continue; }
                    byte[] d;
                    try { d = LerEntrada(e); }
                    catch (Exception ex) { rz.Ilegiveis.Add(nome + " (" + ex.Message + ")"); continue; }
                    if (ExtExe(ext) || nitol)
                    {
                        Resultado r = Analisar(new MemoryStream(d));
                        if (r.Tipo == TipoArquivo.Infectado) rz.Itens.Add(nome + " [" + r.Familia + "]");
                        else if (r.Tipo == TipoArquivo.Componente) rz.Itens.Add(nome + " [arquivo do virus " + r.Familia + "]");
                    }
                    else if (ExtPlanilha(ext))
                    {
                        if (AnalisarPlanilha(new MemoryStream(d)).Tipo == TipoArquivo.Infectado) rz.Itens.Add(nome + " [macro Synaptics]");
                    }
                    else if (nivel < MaxNivelZip)
                        AnalisarZip(new MemoryStream(d), nome + " > ", nivel + 1, rz);
                }
            }
        }

        // Reescreve o zip: executaveis e planilhas infectados voltam ao original,
        // arquivos que sao so o virus saem, o resto e copiado igual.
        // Lanca excecao se algum item nao puder ser lido (o chamador entao mantem o zip original).
        public static void LimparZip(Stream entrada, Stream saida, string prefixo, int nivel, List<string> log)
        {
            using (ZipArchive zi = new ZipArchive(entrada, ZipArchiveMode.Read, true))
            using (ZipArchive zo = new ZipArchive(saida, ZipArchiveMode.Create, true))
            {
                HashSet<string> nomes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (ZipArchiveEntry e in zi.Entries) nomes.Add(e.FullName);
                foreach (ZipArchiveEntry e in zi.Entries)
                {
                    if (e.FullName.EndsWith("/") || e.FullName.EndsWith("\\"))
                    {
                        zo.CreateEntry(e.FullName);
                        continue;
                    }
                    string ext = ExtDe(e.FullName);
                    string nome = e.FullName;
                    string rotulo = prefixo + e.FullName;
                    bool nitol = NomeNitol(e.FullName);
                    if (!ExtRelevanteZip(ext) && !nitol)
                    {
                        // Itens que nao sao executaveis/planilhas/zip: copia direta, sem carregar
                        // tudo na memoria (calibracoes .bin podem ter varios GB).
                        ZipArchiveEntry c = zo.CreateEntry(nome, CompressionLevel.Optimal);
                        c.LastWriteTime = e.LastWriteTime;
                        using (Stream s = e.Open())
                        using (Stream dst = c.Open()) s.CopyTo(dst);
                        continue;
                    }
                    if (e.Length > MaxEntradaZip) throw new InvalidOperationException(rotulo + ": item grande demais para refazer com seguranca");
                    byte[] d = LerEntrada(e); // excecao = zip nao pode ser refeito com seguranca
                    if (ExtExe(ext) || nitol)
                    {
                        Resultado r = Analisar(new MemoryStream(d));
                        if (r.Tipo == TipoArquivo.Componente)
                        {
                            log.Add(rotulo + ": arquivo do virus removido");
                            continue;
                        }
                        if (r.Tipo == TipoArquivo.Infectado)
                        {
                            List<string> cam = new List<string>();
                            try { d = DesinfetarBytes(d, cam); }
                            catch (SoVirusException ex)
                            {
                                log.Add(rotulo + ": arquivo do virus removido (" + ex.Message + ")");
                                continue;
                            }
                            log.Add(rotulo + ": original regenerado (" + string.Join(" + ", cam.ToArray()) + " removido)");
                        }
                    }
                    else if (ExtPlanilha(ext))
                    {
                        if (AnalisarPlanilha(new MemoryStream(d)).Tipo == TipoArquivo.Infectado)
                        {
                            MemoryStream o = new MemoryStream();
                            LimparPlanilha(new MemoryStream(d), o);
                            d = o.ToArray();
                            if (ext == ".xlsm" || ext == ".xltm")
                            {
                                string novo = nome.Substring(0, nome.Length - ext.Length) + (ext == ".xltm" ? ".xltx" : ".xlsx");
                                if (nomes.Contains(novo))
                                    novo = nome.Substring(0, nome.Length - ext.Length) + " (limpo)" + (ext == ".xltm" ? ".xltx" : ".xlsx");
                                nome = novo;
                            }
                            log.Add(rotulo + ": macro do Synaptics removida -> " + nome);
                        }
                    }
                    else if (ext == ".zip" && nivel < MaxNivelZip)
                    {
                        ResultadoZip interno = new ResultadoZip();
                        AnalisarZip(new MemoryStream(d), "", nivel + 1, interno);
                        if (interno.Itens.Count > 0)
                        {
                            MemoryStream o = new MemoryStream();
                            LimparZip(new MemoryStream(d), o, rotulo + " > ", nivel + 1, log);
                            d = o.ToArray();
                        }
                    }
                    ZipArchiveEntry n = zo.CreateEntry(nome, CompressionLevel.Optimal);
                    n.LastWriteTime = e.LastWriteTime;
                    using (Stream s = n.Open()) s.Write(d, 0, d.Length);
                }
            }
        }
    }
}
