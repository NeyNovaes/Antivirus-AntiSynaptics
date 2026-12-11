// AntiSynaptics - contencao antes da limpeza: watchdog do Mofksys, servicos que reabrem virus,
// servicos dos virus e sabotagem do Windows Defender
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Management;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AntiSynaptics
{
    partial class Program
    {
        // SIDs fixos: os nomes "Todos"/"Everyone", "SISTEMA"/"SYSTEM" mudam com o idioma do Windows.
        const string SidTodos = "*S-1-1-0", SidSistema = "*S-1-5-18", SidAdmins = "*S-1-5-32-544";

        // Mofksys: o explorer.exe e o svchost.exe falsos em %windir%\Resources se vigiam (watchdog):
        // finalizado um, o outro o reabre, e a exclusao da "Acesso negado". Ordem obrigatoria:
        // 1) negar execucao pela ACL; 2) finalizar; 3) assumir a posse. A quarentena vem na fase 3.
        static void ContencaoMofksys()
        {
            string res = Path.Combine(Windir, "Resources");
            HashSet<string> exes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (Directory.Exists(res))
                foreach (string f in Motor.ListarArquivos(res, new string[0], new[] { ".exe", ".scr", ".com", ".pif" })) exes.Add(f);
            List<KeyValuePair<int, string>> procs = ProcessosEm(res);
            foreach (KeyValuePair<int, string> p in procs) exes.Add(p.Value);
            if (exes.Count == 0) return;

            Log("    Mofksys em " + res + ": " + exes.Count + " executavel(is), " + procs.Count + " processo(s)", ConsoleColor.Yellow);
            if (!Limpar)
            {
                foreach (string e in exes) Add("Contencao", e, "DETECTADO", "executavel em Windows\\Resources (Mofksys)");
                return;
            }
            foreach (string e in exes)
            {
                bool ok = File.Exists(e) && NegarExecucao(e);
                Log("    " + e + " -> " + (ok ? "execucao bloqueada (ACL)" : "NAO foi possivel bloquear a execucao"), ok ? ConsoleColor.Yellow : ConsoleColor.Red);
                Add("Contencao", e, ok ? "EXECUCAO_BLOQUEADA" : "FALHA", "deny (X) para Todos e SISTEMA antes de finalizar (watchdog)");
            }
            // Finaliza; repete para pegar o que reabriu antes de a ACL valer
            int mortos = 0;
            for (int volta = 0; volta < 3; volta++)
            {
                List<KeyValuePair<int, string>> vivos = ProcessosEm(res);
                if (vivos.Count == 0) break;
                foreach (KeyValuePair<int, string> p in vivos)
                    try { Process.GetProcessById(p.Key).Kill(); mortos++; } catch { }
                System.Threading.Thread.Sleep(500);
            }
            if (mortos > 0) Log("    " + mortos + " processo(s) do Mofksys finalizado(s)", ConsoleColor.Yellow);
            foreach (string e in exes) if (File.Exists(e)) AssumirPosse(e);
        }

        static List<KeyValuePair<int, string>> ProcessosEm(string pasta)
        {
            List<KeyValuePair<int, string>> r = new List<KeyValuePair<int, string>>();
            foreach (Process pr in Process.GetProcesses())
            {
                string exe = CaminhoProcesso(pr.Id);
                if (exe != null && DentroDe(exe, pasta)) r.Add(new KeyValuePair<int, string>(pr.Id, exe));
            }
            return r;
        }

        static bool NegarExecucao(string p)
        {
            string args = "\"" + p + "\" /deny " + SidTodos + ":(X) " + SidSistema + ":(X)";
            if (RodarSaida("icacls.exe", args) == 0) return true;
            AssumirPosse(p);   // sem permissao para mudar a ACL: assume a posse e tenta de novo
            return RodarSaida("icacls.exe", args) == 0;
        }

        static void AssumirPosse(string p)
        {
            RodarSaida("takeown.exe", "/f \"" + p + "\" /a");
            RodarSaida("icacls.exe", "\"" + p + "\" /grant " + SidAdmins + ":F");
        }

        // Servicos de terceiros que reabrem um .exe infectado (ex.: DXPSvc -> Bosch\DXP\DXP.exe, GM MDI)
        // desfariam a limpeza. Sao parados aqui e religados no fim, se o executavel ficar limpo.
        static List<KeyValuePair<string, string>> ServicosPausados = new List<KeyValuePair<string, string>>();

        static void PausarServicosQueReabrem()
        {
            List<string[]> servicos = new List<string[]>();
            HashSet<string> paisInfectados = new HashSet<string>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, ExecutablePath FROM Win32_Process"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string exe = Convert.ToString(o["ExecutablePath"]);
                        if (DeTerceiro(exe) && Classificar(exe) != null) paisInfectados.Add(Convert.ToString(o["ParentProcessId"]));
                    }
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, State, ProcessId, PathName FROM Win32_Service"))
                    foreach (ManagementObject o in s.Get())
                        servicos.Add(new[] { Convert.ToString(o["Name"]), Convert.ToString(o["State"]),
                                             Convert.ToString(o["ProcessId"]), Convert.ToString(o["PathName"]) });
            }
            catch (Exception ex) { Log("    Nao foi possivel listar servicos: " + ex.Message, ConsoleColor.DarkYellow); return; }

            foreach (string[] sv in servicos)
            {
                if (sv[1] != "Running") continue;
                string exe = CaminhoDoComando(sv[3]);
                if (!DeTerceiro(exe) || LocalSuspeito(exe)) continue;   // servicos do proprio virus: fase 2
                bool proprio = Classificar(exe) != null;
                if (!proprio && !paisInfectados.Contains(sv[2])) continue;
                string motivo = proprio ? "o executavel do servico esta infectado" : "o servico abriu um programa infectado";
                string st = "DETECTADO";
                if (Limpar)
                {
                    try
                    {
                        using (ServiceController sc = new ServiceController(sv[0]))
                        {
                            sc.Stop();
                            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                        }
                        ServicosPausados.Add(new KeyValuePair<string, string>(sv[0], exe));
                        st = "PAUSADO";
                    }
                    catch (Exception ex) { st = "FALHA: " + ex.Message; }
                }
                Log("    Servico " + sv[0] + " (" + exe + "): " + motivo + " -> " + st, ConsoleColor.Yellow);
                Add("Servico", sv[0], st, motivo + "; " + exe + (st == "PAUSADO" ? "; sera religado no fim se ficar limpo" : ""));
            }
        }

        static void ReligarServicos()
        {
            foreach (KeyValuePair<string, string> sv in ServicosPausados)
            {
                // Analisar de novo (o cache de Classificar guarda o estado de antes da limpeza)
                Resultado r = File.Exists(sv.Value) ? Motor.AnalisarArquivo(sv.Value) : null;
                string st;
                if (r == null || r.Tipo != TipoArquivo.Limpo)
                    st = "MANTIDO_PARADO";
                else
                {
                    try
                    {
                        using (ServiceController sc = new ServiceController(sv.Key))
                        {
                            sc.Start();
                            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                        }
                        st = "RELIGADO";
                    }
                    catch (Exception ex) { st = "FALHA: " + ex.Message + " (inicie manualmente)"; }
                }
                Log("  Servico " + sv.Key + " -> " + st, st == "RELIGADO" ? ConsoleColor.Green : ConsoleColor.Red);
                Add("Servico", sv.Key, st, st == "MANTIDO_PARADO" ? sv.Value + " continua infectado ou nao existe" : sv.Value);
            }
        }

        static bool DeTerceiro(string exe)
        {
            return !string.IsNullOrEmpty(exe) && File.Exists(exe) && !DentroDe(exe, Windir);
        }

        // Servicos dos virus: executavel em local tipico (Windows\Resources...), arquivo do virus
        // (ex.: robo DDoS do Nitol) ou o nome falso "Distribu??? Transaction Coordinator Service".
        static void VarrerServicos(HashSet<string> componentes)
        {
            List<string[]> servicos = new List<string[]>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, DisplayName, PathName FROM Win32_Service"))
                    foreach (ManagementObject o in s.Get())
                        servicos.Add(new[] { Convert.ToString(o["Name"]), Convert.ToString(o["DisplayName"]), Convert.ToString(o["PathName"]) });
            }
            catch (Exception ex) { Log("  Nao foi possivel listar servicos: " + ex.Message, ConsoleColor.DarkYellow); return; }

            foreach (string[] sv in servicos)
            {
                string alvo = CaminhoDoComando(sv[2]);
                bool nomeNitol = Regex.IsMatch(sv[1] ?? "", @"^Distribu\w+\s+Transaction Coordinator Service", RegexOptions.IgnoreCase);
                if (alvo == null || (alvo.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) && !LocalSuspeito(alvo)))
                {
                    if (nomeNitol) Add("Servico", sv[0], "SUSPEITO", "nome falso do Nitol, executavel nao identificado: " + sv[2]);
                    continue;
                }
                bool ruim = LocalSuspeito(alvo) || Classificar(alvo) == "Componente";
                if (!ruim)
                {
                    if (nomeNitol)
                    {
                        Log("  Servico " + sv[0] + " \"" + sv[1] + "\": nome falso do Nitol, conteudo nao reconhecido - mantido", ConsoleColor.DarkYellow);
                        Add("Servico", sv[0], "SUSPEITO", sv[1] + "; " + sv[2]);
                    }
                    continue;
                }
                componentes.Add(alvo);
                string st = "DETECTADO";
                if (Limpar)
                {
                    try
                    {
                        using (ServiceController sc = new ServiceController(sv[0]))
                            if (sc.Status != ServiceControllerStatus.Stopped)
                            {
                                sc.Stop();
                                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                            }
                    }
                    catch { }
                    st = RodarSaida("sc.exe", "delete \"" + sv[0] + "\"") == 0 ? "REMOVIDO" : "FALHA ao remover o servico";
                }
                Log("  Servico do virus " + sv[0] + " \"" + sv[1] + "\" -> " + sv[2] + " -> " + st, ConsoleColor.Yellow);
                Add("Servico", sv[0], st, sv[1] + "; " + sv[2]);
            }
        }

        // O Mofksys desliga o Defender: valores "Disable..." na politica e Start = 4 nos servicos.
        // So os valores que DESLIGAM a protecao sao removidos: o resto da politica pode ser de GPO legitima.
        static void VerificarDefenderSabotado()
        {
            const string pol = @"SOFTWARE\Policies\Microsoft\Windows Defender";
            Dictionary<string, string[]> valores = new Dictionary<string, string[]>();
            valores[pol] = new[] { "DisableAntiSpyware", "DisableAntiVirus", "DisableRoutinelyTakingAction" };
            valores[pol + @"\Real-Time Protection"] = new[] { "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
                "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection" };
            bool algum = false;
            using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            {
                foreach (KeyValuePair<string, string[]> kv in valores)
                {
                    RegistryKey k = Abrir(hklm, kv.Key);
                    if (k == null) continue;
                    using (k)
                        foreach (string nome in kv.Value)
                        {
                            object v = k.GetValue(nome);
                            if (v == null || Convert.ToString(v) != "1") continue;
                            algum = true;
                            string st = "DETECTADO";
                            if (Limpar)
                            {
                                try { k.DeleteValue(nome); st = "REMOVIDO"; }
                                catch (Exception ex) { st = "FALHA: " + ex.Message; }
                            }
                            Log("  Defender desativado por politica: HKLM\\" + kv.Key + "\\" + nome + " = 1 -> " + st, ConsoleColor.Yellow);
                            Add("Defender", "HKLM\\" + kv.Key + "\\" + nome, st, "politica que desliga a protecao");
                        }
                }
                // Padrao do Windows: WinDefend 2 (automatico), wscsvc 2, SecurityHealthService 3 (manual)
                Dictionary<string, int> padrao = new Dictionary<string, int>();
                padrao["WinDefend"] = 2; padrao["wscsvc"] = 2; padrao["SecurityHealthService"] = 3;
                foreach (KeyValuePair<string, int> sv in padrao)
                {
                    string sub = @"SYSTEM\CurrentControlSet\Services\" + sv.Key;
                    RegistryKey k = Abrir(hklm, sub);
                    if (k == null) continue;
                    using (k)
                    {
                        object v = k.GetValue("Start");
                        if (v == null || Convert.ToString(v) != "4") continue;
                        algum = true;
                        string st = "DETECTADO";
                        if (Limpar)
                        {
                            try { k.SetValue("Start", sv.Value, RegistryValueKind.DWord); st = "RESTAURADO_PADRAO"; }
                            catch (Exception ex) { st = "FALHA: " + ex.Message; }
                        }
                        Log("  Servico " + sv.Key + " desativado (Start = 4) -> " + st, ConsoleColor.Yellow);
                        Add("Defender", "HKLM\\" + sub + "\\Start", st, "padrao = " + sv.Value + "; vale apos reiniciar");
                    }
                }
            }
            if (algum)
                Log("  Para reativar o Defender por completo (exclusoes, protecao em tempo real), rode " +
                    "scripts\\triagem\\Executar-Reativar-Defender.cmd e reinicie.", ConsoleColor.DarkYellow);
        }

        static int RodarSaida(string exe, string args)
        {
            try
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
                    if (!p.WaitForExit(120000)) { try { p.Kill(); } catch { } return -1; }
                    return p.ExitCode;
                }
            }
            catch { return -1; }
        }
    }
}
