// AntiSynaptics - fase 5: recuperacao da quarentena do Windows Defender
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
        // 5. Quarentena do Windows Defender -------------------------------------
        static void FaseDefender()
        {
            Log("5/5 Recuperando arquivos da quarentena do Windows Defender...", ConsoleColor.Cyan);
            const string ns = @"root\Microsoft\Windows\Defender";
            Dictionary<long, string> ameacas = new Dictionary<long, string>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ns, "SELECT ThreatID, ThreatName FROM MSFT_MpThreat"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string nome = Convert.ToString(o["ThreatName"]);
                        if (NomesAmeacasDefender.Any(x => nome.IndexOf(x, StringComparison.OrdinalIgnoreCase) >= 0))
                            ameacas[Convert.ToInt64(o["ThreatID"])] = nome;
                    }
            }
            catch (Exception ex) { Log("    Nao foi possivel consultar o Defender: " + ex.Message, ConsoleColor.DarkYellow); return; }
            if (ameacas.Count == 0) { Log("    Nenhuma deteccao destes virus no historico do Defender."); return; }

            Dictionary<string, HashSet<string>> origens = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(ns, "SELECT ThreatID, Resources FROM MSFT_MpThreatDetection"))
                    foreach (ManagementObject o in s.Get())
                    {
                        if (!ameacas.ContainsKey(Convert.ToInt64(o["ThreatID"]))) continue;
                        string[] recursos = o["Resources"] as string[];
                        if (recursos == null) continue;
                        foreach (string rc in recursos)
                        {
                            string orig;
                            if (rc.StartsWith("containerfile:_")) orig = rc.Substring(15);
                            else if (rc.StartsWith("file:_") && !rc.Contains("->")) orig = rc.Substring(6);
                            else continue;
                            string nm = Path.GetFileName(orig);
                            if (!origens.ContainsKey(nm)) origens[nm] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            origens[nm].Add(orig);
                        }
                    }
            }
            catch { }

            string pastaRest = Path.Combine(Base, "Restaurar_" + Carimbo);
            string pastaRec = Path.Combine(PastaRelatorio, "Recuperados");
            Directory.CreateDirectory(pastaRest);
            Directory.CreateDirectory(pastaRec);
            string mpcmd = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
            PowerShell("Add-MpPreference -ExclusionPath '" + pastaRest.Replace("'", "''") + "'");
            Log("    Exclusao temporaria do Defender criada: " + pastaRest);
            try
            {
                foreach (string nome in ameacas.Values.Distinct())
                {
                    Log("    Restaurando '" + nome + "'...");
                    Rodar(mpcmd, "-Restore -Name \"" + nome + "\" -All -Path \"" + pastaRest + "\"");
                }
                foreach (string f in Directory.GetFiles(pastaRest, "*", SearchOption.AllDirectories))
                {
                    string nm = Path.GetFileName(f);
                    string ext = Path.GetExtension(nm).ToLowerInvariant();
                    bool planilha = ExtPlanilha.Contains(ext);
                    bool zip = ext == ".zip";
                    string limpo = Path.Combine(pastaRec, planilha ? Path.ChangeExtension(nm, ".xlsx") : nm);
                    for (int k = 1; File.Exists(limpo); k++)
                        limpo = Path.Combine(pastaRec, Path.GetFileNameWithoutExtension(nm) + "_" + k + Path.GetExtension(limpo));
                    bool recuperavel;
                    string motivo = "";
                    if (zip)
                    {
                        Motor.ResultadoZip rz = Motor.AnalisarZip(f);
                        recuperavel = rz.Itens.Count > 0 && rz.Ilegiveis.Count == 0;
                        if (!recuperavel) motivo = rz.Itens.Count == 0 ? "zip sem virus conhecido" : "zip com itens ilegiveis";
                    }
                    else
                    {
                        Resultado r = planilha ? Motor.AnalisarPlanilha(f) : Motor.AnalisarArquivo(f);
                        recuperavel = r.Tipo == TipoArquivo.Infectado && r.Familia != Motor.FamiliaXls;
                        motivo = r.Detalhe;
                    }
                    if (!recuperavel)
                    {
                        Log("    " + nm + " -> nao contem original recuperavel", ConsoleColor.DarkYellow);
                        Add("Defender", nm, "NAO_RECUPERAVEL", motivo);
                        continue;
                    }
                    try
                    {
                        string det;
                        if (planilha) { Motor.LimparPlanilha(f, limpo); det = "planilha limpa em " + limpo; }
                        else if (zip)
                        {
                            List<string> lz = new List<string>();
                            using (FileStream fi = new FileStream(f, FileMode.Open, FileAccess.Read))
                            using (FileStream fo = new FileStream(limpo, FileMode.Create, FileAccess.Write))
                                Motor.LimparZip(fi, fo, "", 0, lz);
                            det = "zip refeito em " + limpo + " (" + string.Join("; ", lz.ToArray()) + ")";
                        }
                        else
                        {
                            List<string> cam = Motor.Desinfetar(f, limpo);
                            string ass = Motor.AssinaturaValida(limpo);
                            det = "virus removido: " + string.Join(" + ", cam.ToArray()) + "; original limpo em " + limpo + "; assinatura: " + (ass ?? "ausente/invalida");
                        }
                        string st = "RECUPERADO";
                        List<string> cands = new List<string>();
                        HashSet<string> hs;
                        if (origens.TryGetValue(nm, out hs))
                            cands = hs.Where(x => x.IndexOf("\\AntiSynaptics", StringComparison.OrdinalIgnoreCase) < 0 &&
                                                  x.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) < 0 &&
                                                  // nunca devolver para locais/nomes do proprio virus
                                                  // (ex.: C:\ProgramData\Synaptics\Synaptics.exe, ._cache_*)
                                                  !LocalSuspeito(x) && !NomeDeVirus(x) &&
                                                  Path.GetFileName(x).IndexOf("._cache_", StringComparison.OrdinalIgnoreCase) < 0).ToList();
                        if (!planilha && cands.Count == 1 && !File.Exists(cands[0]))
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(cands[0]));
                            File.Copy(limpo, cands[0]);
                            st = "DEVOLVIDO_AO_LOCAL";
                            det += "; devolvido para " + cands[0];
                        }
                        else if (cands.Count > 0)
                            det += "; local original provavel: " + string.Join(" | ", cands.ToArray()) + " (copie manualmente)";
                        Log("    " + nm + " -> " + st + " (" + det + ")", ConsoleColor.Green);
                        Add("Defender", nm, st, det);
                    }
                    catch (Exception ex)
                    {
                        Log("    " + nm + " -> FALHA " + ex.Message, ConsoleColor.Red);
                        Add("Defender", nm, "FALHA", ex.Message);
                    }
                }
            }
            finally
            {
                try { Directory.Delete(pastaRest, true); } catch { }
                PowerShell("Remove-MpPreference -ExclusionPath '" + pastaRest.Replace("'", "''") + "'");
                Log("    Exclusao temporaria removida e copias infectadas apagadas.");
            }
        }

        static void PowerShell(string comando)
        {
            string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            Rodar(ps, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + comando.Replace("\"", "\\\"") + "\"");
        }

        static void Rodar(string exe, string args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(exe, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd();
                p.StandardError.ReadToEnd();
                p.WaitForExit(120000);
            }
        }
    }
}
