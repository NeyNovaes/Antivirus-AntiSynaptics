// AntiSynaptics - arquivos .rar com o lpk.dll do Nitol (removido pelo Rar.exe do WinRAR)
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Globalization;
using System.Collections.Generic;

namespace AntiSynaptics
{
    partial class Program
    {
        // O Nitol usa o WinRAR do PC para enfiar o lpk.dll dentro de .rar que tem executaveis.
        // Sem WinRAR nao ha como mexer no .rar: so avisamos.
        static string rarExe;
        static bool rarProcurado;

        // Rar.exe, mas so depois de conferir que ele e a pasta dele estao limpos: rodar um
        // Rar.exe infectado, ou com lpk.dll falso ao lado, ativaria o virus.
        static string WinRar()
        {
            if (rarProcurado) return rarExe;
            rarProcurado = true;
            string[] bases = {
                Environment.GetEnvironmentVariable("ProgramW6432"),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
            };
            foreach (string b in bases.Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                string c = Path.Combine(b, "WinRAR", "Rar.exe");
                if (!File.Exists(c)) continue;
                if (Motor.AnalisarArquivo(c).Tipo != TipoArquivo.Limpo)
                {
                    Log("  AVISO: " + c + " esta infectado - nao sera usado (rode a limpeza e depois de novo)", ConsoleColor.Red);
                    continue;
                }
                bool ok = true;
                foreach (string dll in new[] { "lpk.dll", "usp10.dll" })
                {
                    string p = Path.Combine(Path.GetDirectoryName(c), dll);
                    if (!File.Exists(p)) continue;
                    Resultado r = Motor.AnalisarArquivo(p);
                    if (r.Tipo == TipoArquivo.Componente && Limpar && ParaQuarentena(p) == "REMOVIDO")
                    {
                        Add("Componente", p, "REMOVIDO", "lpk.dll falso ao lado do Rar.exe");
                        continue;
                    }
                    Log("  AVISO: " + p + " ao lado do Rar.exe - WinRAR nao sera usado", ConsoleColor.Red);
                    ok = false;
                }
                if (ok) { rarExe = c; break; }
            }
            return rarExe;
        }

        static readonly Encoding Oem = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);

        static int RodarRar(string args, out byte[] saida)
        {
            ProcessStartInfo psi = new ProcessStartInfo(WinRar(), args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process p = Process.Start(psi))
            {
                MemoryStream m = new MemoryStream();
                System.Threading.Tasks.Task erro = p.StandardError.ReadToEndAsync();
                p.StandardOutput.BaseStream.CopyTo(m);
                if (!p.WaitForExit(600000)) { try { p.Kill(); } catch { } throw new TimeoutException("Rar.exe nao respondeu"); }
                erro.Wait();
                saida = m.ToArray();
                return p.ExitCode;
            }
        }

        // Retorna true se o .rar tinha o lpk.dll do Nitol.
        static bool ProcessarRar(string p)
        {
            if (WinRar() == null)
            {
                // Sem WinRAR: procura o nome dentro do arquivo (nomes ficam visiveis no cabecalho)
                if (!ContemTexto(p, "lpk.dll")) return false;
                LimparLinha();
                Log("  " + p + " -> contem um lpk.dll: instale o WinRAR para a limpeza automatica", ConsoleColor.Yellow);
                Add("Rar", p, "RAR_COM_LPK", "WinRAR nao encontrado; abra o .rar e apague o lpk.dll manualmente");
                return true;
            }
            List<string> ruins = new List<string>();
            bool senha = false;
            try
            {
                byte[] lista;
                RodarRar("lb -p- \"" + p + "\"", out lista);   // sem -idq: ele esconderia a listagem
                foreach (string n in Oem.GetString(lista).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!Path.GetFileName(n.Replace('/', '\\')).Equals("lpk.dll", StringComparison.OrdinalIgnoreCase)) continue;
                    byte[] d;
                    RodarRar("p -inul -p- \"" + p + "\" \"" + n + "\"", out d);
                    if (d.Length == 0) { senha = true; ruins.Add(n); continue; }
                    if (Motor.Analisar(new MemoryStream(d)).Tipo == TipoArquivo.Componente) ruins.Add(n);
                }
            }
            catch (Exception ex)
            {
                Add("Rar", p, "FALHA", ex.Message);
                return false;
            }
            if (ruins.Count == 0) return false;
            string itens = string.Join("; ", ruins.ToArray());
            string st, det = "lpk.dll do Nitol: " + itens;
            if (senha) { st = "RAR_COM_SENHA"; det += "; arquivo com senha: remova o lpk.dll manualmente"; }
            else if (!Limpar) st = "RAR_INFECTADO";
            else
            {
                try { File.Copy(p, DestinoQuarentena(p), true); } catch { det += "; nao foi possivel guardar copia"; }
                FileAttributes attr = File.GetAttributes(p);
                File.SetAttributes(p, FileAttributes.Normal);
                byte[] lixo;
                int rc = RodarRar("d -p- -idq -y \"" + p + "\" " + string.Join(" ", ruins.Select(x => "\"" + x + "\"").ToArray()), out lixo);
                try { File.SetAttributes(p, attr); } catch { }
                st = rc == 0 ? "RAR_LIMPO" : "FALHA (Rar.exe codigo " + rc + "; copia original na quarentena)";
            }
            LimparLinha();
            Log("  " + p + " -> " + st + " " + det, st.StartsWith("FALHA") ? ConsoleColor.Red : ConsoleColor.Yellow);
            Add("Rar", p, st, det);
            return true;
        }

        // Procura um texto (ASCII e UTF-16) no arquivo, em blocos, ate 256 MB.
        static bool ContemTexto(string p, string texto)
        {
            byte[][] alvos = { Encoding.ASCII.GetBytes(texto), Encoding.Unicode.GetBytes(texto) };
            try
            {
                using (FileStream fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    byte[] buf = new byte[4 * 1024 * 1024 + 64];
                    int guardado = 0;
                    long lido = 0;
                    while (lido < 256L * 1024 * 1024)
                    {
                        int n = fs.Read(buf, guardado, buf.Length - guardado);
                        if (n <= 0) break;
                        lido += n;
                        int total = guardado + n;
                        string s = Encoding.GetEncoding(28591).GetString(buf, 0, total).ToLowerInvariant();
                        foreach (byte[] a in alvos)
                            if (s.Contains(Encoding.GetEncoding(28591).GetString(a))) return true;
                        guardado = Math.Min(64, total);
                        Buffer.BlockCopy(buf, total - guardado, buf, 0, guardado);
                    }
                }
            }
            catch { }
            return false;
        }
    }
}
