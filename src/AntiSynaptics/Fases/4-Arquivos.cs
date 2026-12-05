// AntiSynaptics - fase 4: varredura dos discos (executaveis, planilhas, zip, caches, autorun)
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Management;
using System.Reflection;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AntiSynaptics
{
    partial class Program
    {
        // 4. Varredura dos discos -----------------------------------------------
        static void FaseArquivos()
        {
            List<string> raizes = new List<string>(Caminhos);
            if (raizes.Count == 0)
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!d.IsReady) continue;
                        if (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable ||
                            (IncluirRede && d.DriveType == DriveType.Network))
                            raizes.Add(d.RootDirectory.FullName);
                    }
                    catch { }
                }
            }
            List<string> ignorar = new List<string> {
                Path.Combine(Windir, "WinSxS"), Path.Combine(Windir, "servicing"),
                Path.Combine(Windir, "SoftwareDistribution"), Base
            };
            HashSet<string> exts = new HashSet<string>(ExtExe);
            exts.UnionWith(ExtPlanilha);
            exts.Add(".zip");
            int total = 0, achados = 0;
            foreach (string raiz in raizes)
            {
                if (!Directory.Exists(raiz)) { Log("  Caminho nao encontrado: " + raiz, ConsoleColor.DarkYellow); continue; }
                Log("4/5 Listando executaveis e planilhas em " + raiz + " ...", ConsoleColor.Cyan);
                List<string> lista = Motor.ListarArquivos(raiz, ignorar, exts);
                Log("    " + lista.Count + " arquivos. Analisando...");
                List<string> caches = new List<string>();
                int i = 0;
                foreach (string p in lista)
                {
                    i++; total++;
                    if (i % 250 == 0 || i == lista.Count) Progresso(i, lista.Count);
                    if (Path.GetFileName(p).StartsWith("._cache_", StringComparison.OrdinalIgnoreCase)) caches.Add(p);
                    if (Path.GetExtension(p).Equals(".zip", StringComparison.OrdinalIgnoreCase))
                    {
                        if (ProcessarZip(p)) achados++;
                        continue;
                    }
                    bool planilha = ExtPlanilha.Contains(Path.GetExtension(p).ToLowerInvariant());
                    Resultado r = planilha ? Motor.AnalisarPlanilha(p) : Motor.AnalisarArquivo(p);
                    if (r.Tipo == TipoArquivo.Infectado)
                    {
                        achados++;
                        string st, det;
                        if (!Limpar) { st = "INFECTADO"; det = r.Familia + "; " + r.Detalhe; }
                        else if (planilha) RestaurarPlanilha(p, out st, out det);
                        else Restaurar(p, out st, out det);
                        LimparLinha();
                        Log("  " + p + " -> " + st + " " + det, st.StartsWith("FALHA") ? ConsoleColor.Red : ConsoleColor.Yellow);
                        Add(planilha ? "Planilha" : "Arquivo", p, st, det);
                    }
                    else if (r.Tipo == TipoArquivo.Componente)
                    {
                        achados++;
                        string st = Limpar ? ParaQuarentena(p) : "COMPONENTE";
                        LimparLinha();
                        Log("  " + p + " -> arquivo do virus (" + r.Familia + ") -> " + st, ConsoleColor.Yellow);
                        Add("Arquivo", p, st, r.Familia + "; " + r.Detalhe);
                    }
                    else if (r.Tipo == TipoArquivo.BloqueadoAntivirus)
                    {
                        LimparLinha();
                        Log("  " + p + " -> " + r.Detalhe, ConsoleColor.Magenta);
                        Add("Arquivo", p, "BLOQUEADO_ANTIVIRUS", r.Detalhe);
                    }
                }
                LimparLinha();
                TratarCaches(caches);
                TratarAutorun(raiz);
            }
            Log("    Total: " + total + " arquivos analisados, " + achados + " infectados/arquivos de virus.");
        }

        // .zip: nunca e apagado. Se possivel, e refeito com os originais regenerados;
        // se nao, e mantido e renomeado com um aviso. Retorna true se havia virus.
        const string AvisoZip = " [CUIDADO - CONTEM VIRUS - use o AntiSynaptics]";

        static bool ProcessarZip(string p)
        {
            Motor.ResultadoZip rz = Motor.AnalisarZip(p);
            if (rz.Bloqueado)
            {
                LimparLinha();
                Log("  " + p + " -> zip bloqueado pelo antivirus", ConsoleColor.Magenta);
                Add("Zip", p, "BLOQUEADO_ANTIVIRUS", rz.Erro);
                return false;
            }
            if (rz.Itens.Count == 0) return false;
            string itens = string.Join("; ", rz.Itens.ToArray());
            LimparLinha();
            if (!Limpar)
            {
                Log("  " + p + " -> ZIP_INFECTADO: " + itens, ConsoleColor.Yellow);
                Add("Zip", p, "ZIP_INFECTADO", itens);
                return true;
            }
            string tmp = p + ".antisynaptics.tmp";
            string st, det;
            try
            {
                if (rz.Ilegiveis.Count > 0)
                    throw new InvalidOperationException("itens que nao podem ser lidos (senha ou compactacao nao suportada): " +
                                                        string.Join("; ", rz.Ilegiveis.ToArray()));
                List<string> log = new List<string>();
                using (FileStream fi = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (FileStream fo = new FileStream(tmp, FileMode.Create, FileAccess.Write))
                    Motor.LimparZip(fi, fo, "", 0, log);
                Motor.ResultadoZip conf = Motor.AnalisarZip(tmp);
                if (conf.Itens.Count > 0 || conf.Bloqueado)
                    throw new InvalidOperationException("o zip refeito ainda contem virus");
                try { File.Copy(p, DestinoQuarentena(p), true); } catch { }
                FileAttributes attr = File.GetAttributes(p);
                File.SetAttributes(p, FileAttributes.Normal);
                File.Copy(tmp, p, true);
                File.Delete(tmp);
                try { File.SetAttributes(p, attr); } catch { }
                st = "ZIP_RESTAURADO";
                det = string.Join("; ", log.ToArray());
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                det = "nao foi possivel limpar (" + ex.Message + "); virus: " + itens;
                try
                {
                    string dir = Path.GetDirectoryName(p);
                    string nomeBase = Path.GetFileNameWithoutExtension(p);
                    string novo = Path.Combine(dir, nomeBase + AvisoZip + ".zip");
                    for (int k = 2; File.Exists(novo); k++) novo = Path.Combine(dir, nomeBase + AvisoZip + " " + k + ".zip");
                    if (nomeBase.IndexOf("CONTEM VIRUS - use o AntiSynaptics", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        st = "ZIP_JA_SINALIZADO";
                    }
                    else
                    {
                        File.Move(p, novo);
                        st = "ZIP_RENOMEADO";
                        det += "; renomeado para " + novo;
                    }
                }
                catch (Exception ex2) { st = "FALHA"; det += "; nao foi possivel renomear: " + ex2.Message; }
            }
            Log("  " + p + " -> " + st + " " + det, st == "ZIP_RESTAURADO" ? ConsoleColor.Yellow : ConsoleColor.Red);
            Add("Zip", p, st, det);
            return true;
        }

        // O Synaptics deixa "._cache_<nome>.exe" (copia oculta do original) ao lado do infectado.
        static void TratarCaches(List<string> caches)
        {
            foreach (string c in caches)
            {
                if (!File.Exists(c)) continue;
                string alvo = Path.Combine(Path.GetDirectoryName(c), Path.GetFileName(c).Substring("._cache_".Length));
                Resultado rc = Motor.AnalisarArquivo(c);
                if (rc.Tipo != TipoArquivo.Limpo) continue; // ja tratado pela varredura normal
                string st, det;
                if (File.Exists(alvo))
                {
                    Resultado ra = Motor.AnalisarArquivo(alvo);
                    if (ra.Tipo == TipoArquivo.Limpo || !Limpar)
                    {
                        st = Limpar ? ParaQuarentena(c) : "CACHE_DO_VIRUS";
                        det = "copia do original criada pelo Synaptics";
                    }
                    else continue; // o principal nao foi restaurado: manter o cache como reserva
                }
                else
                {
                    det = "programa principal ausente: o cache e o original";
                    if (Limpar)
                    {
                        try { File.SetAttributes(c, FileAttributes.Normal); File.Move(c, alvo); st = "CACHE_VIROU_ORIGINAL"; det += " -> " + alvo; }
                        catch (Exception ex) { st = "FALHA"; det += "; " + ex.Message; }
                    }
                    else st = "CACHE_ORFAO";
                }
                Log("  " + c + " -> " + st, ConsoleColor.Yellow);
                Add("Cache", c, st, det);
            }
        }

        // autorun.inf criado pelo Synaptics em pendrives/discos
        static void TratarAutorun(string raiz)
        {
            string ar = Path.Combine(raiz, "autorun.inf");
            try
            {
                if (!File.Exists(ar)) return;
                string txt = File.ReadAllText(ar);
                bool ruim = txt.IndexOf("Synaptics", StringComparison.OrdinalIgnoreCase) >= 0;
                foreach (Match m in Regex.Matches(txt, @"^\s*(ShellExecute|open|shell\\[^=]*\\command)\s*=\s*(.+)$", RegexOptions.IgnoreCase | RegexOptions.Multiline))
                {
                    string alvo = CaminhoDoComando(m.Groups[2].Value.Trim());
                    if (alvo != null && !Path.IsPathRooted(alvo)) alvo = Path.Combine(raiz, alvo);
                    if (Classificar(alvo) != null) ruim = true;
                }
                if (!ruim) return;
                string st = Limpar ? ParaQuarentena(ar) : "DETECTADO";
                Log("  " + ar + " -> autorun do virus -> " + st, ConsoleColor.Yellow);
                Add("Autorun", ar, st, txt.Replace("\r", " ").Replace("\n", " "));
            }
            catch { }
        }

        static void Restaurar(string p, out string status, out string detalhe)
        {
            string tmp = p + ".antisynaptics.tmp";
            try
            {
                List<string> camadas = Motor.Desinfetar(p, tmp);
                if (camadas.Count == 0) { status = "JA_LIMPO"; detalhe = ""; return; }
                string ass = Motor.AssinaturaValida(tmp);
                detalhe = "virus removido: " + string.Join(" + ", camadas.ToArray()) + "; assinatura do original: " +
                          (ass != null ? "valida (" + ass + ")" : "ausente/invalida");
                try { File.Copy(p, DestinoQuarentena(p), true); }
                catch { detalhe += "; nao foi possivel guardar copia do infectado"; }
                FileAttributes attr = File.GetAttributes(p);
                File.SetAttributes(p, FileAttributes.Normal);
                try
                {
                    File.Copy(tmp, p, true);
                    File.Delete(tmp);
                    try { File.SetAttributes(p, attr & ~(FileAttributes.Hidden | FileAttributes.System)); } catch { }
                    status = "RESTAURADO";
                }
                catch
                {
                    if (Motor.SubstituirNoReinicio(tmp, p)) { status = "RESTAURA_NO_REINICIO"; detalhe += "; arquivo em uso"; }
                    else throw;
                }
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                status = "FALHA";
                detalhe = ex.Message;
            }
        }

        // Planilha: gera .xlsx sem a macro; a infectada vai para a quarentena.
        static void RestaurarPlanilha(string p, out string status, out string detalhe)
        {
            string tmp = p + ".antisynaptics.tmp";
            try
            {
                Motor.LimparPlanilha(p, tmp);
                if (Motor.AnalisarPlanilha(tmp).Tipo != TipoArquivo.Limpo) throw new InvalidOperationException("a macro continua presente");
                string ext = Path.GetExtension(p).ToLowerInvariant();
                string novaExt = ext == ".xltm" ? ".xltx" : ".xlsx";
                string destino = Path.ChangeExtension(p, novaExt);
                if (!destino.Equals(p, StringComparison.OrdinalIgnoreCase) && File.Exists(destino))
                    destino = Path.Combine(Path.GetDirectoryName(p), Path.GetFileNameWithoutExtension(p) + " (limpo)" + novaExt);
                File.Copy(p, DestinoQuarentena(p), true);
                File.SetAttributes(p, FileAttributes.Normal);
                if (destino.Equals(p, StringComparison.OrdinalIgnoreCase)) File.Copy(tmp, p, true);
                else { File.Copy(tmp, destino, true); File.Delete(p); }
                File.Delete(tmp);
                status = "RESTAURADO";
                detalhe = "macro do Synaptics removida; planilha limpa: " + destino;
            }
            catch (Exception ex)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                status = "FALHA";
                detalhe = ex.Message;
            }
        }

        static string DestinoQuarentena(string p)
        {
            string rel = p.Replace(":", "");
            if (rel.StartsWith("\\\\")) rel = "UNC\\" + rel.TrimStart('\\');
            string d = Path.Combine(PastaQuarentena, rel.TrimStart('\\') + ".vir");
            Directory.CreateDirectory(Path.GetDirectoryName(d));
            return d;
        }

        static string ParaQuarentena(string p)
        {
            try
            {
                File.SetAttributes(p, FileAttributes.Normal);
                string d = DestinoQuarentena(p);
                if (File.Exists(d)) File.Delete(d);
                File.Move(p, d);
                return "REMOVIDO";
            }
            catch
            {
                try { File.Delete(p); return "APAGADO"; }
                catch (Exception ex)
                {
                    if (Motor.SubstituirNoReinicio(p, null)) return "APAGA_NO_REINICIO";
                    return "FALHA: " + ex.Message;
                }
            }
        }
    }
}
