// AntiSynaptics - agentes de acesso remoto usados em fraude bancaria (ex.: InfraSync)
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AntiSynaptics
{
    partial class Program
    {
        static bool FraudeBancariaDetectada;

        // Ordem obrigatoria: 1) tarefas (a "Recovery" reinstalaria o agente); 2) servicos;
        // 3) processos; 4) arquivos para a quarentena; 5) "Programas e Recursos";
        // 6) bloqueio do servidor de comando no firewall. Os indicadores ficam em
        // Motor/Sistema/AgentesRemotos.cs.
        static void ContencaoAgentesRemotos()
        {
            HashSet<string> arquivos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<AgenteRemoto> achados = new HashSet<AgenteRemoto>();

            // 1. Tarefas agendadas
            try
            {
                Type t = Type.GetTypeFromProgID("Schedule.Service");
                dynamic svc = Activator.CreateInstance(t);
                svc.Connect();
                VarrerTarefasAgente(svc.GetFolder("\\"), arquivos, achados);
            }
            catch (Exception ex) { Log("    Nao foi possivel ler as tarefas agendadas: " + ex.Message, ConsoleColor.DarkYellow); }

            // 2. Servicos
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name, DisplayName, PathName FROM Win32_Service"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string nome = Convert.ToString(o["Name"]), cmd = Convert.ToString(o["PathName"]);
                        string exe = CaminhoDoComando(cmd);
                        AgenteRemoto a = Motor.AgentePorComando(cmd) ?? Motor.AgentePorCaminho(exe, ProgramData);
                        if (a == null) continue;
                        achados.Add(a);
                        if (exe != null) arquivos.Add(exe);
                        string st = "DETECTADO";
                        if (Limpar)
                        {
                            try
                            {
                                using (ServiceController sc = new ServiceController(nome))
                                    if (sc.Status != ServiceControllerStatus.Stopped) { sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20)); }
                            }
                            catch { }
                            st = RodarSaida("sc.exe", "delete \"" + nome + "\"") == 0 ? "REMOVIDO" : "FALHA ao remover o servico";
                        }
                        Log("    Servico do agente remoto " + nome + " -> " + st, ConsoleColor.Red);
                        Add("Agente remoto", "Servico " + nome, st, a.Nome + "; " + cmd);
                    }
            }
            catch { }

            // 3. Processos (pelo nome/pasta, pela linha de comando ou pelo hash)
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process"))
                    foreach (ManagementObject o in s.Get())
                    {
                        int pid = Convert.ToInt32(o["ProcessId"]);
                        string exe = Convert.ToString(o["ExecutablePath"]), cmd = Convert.ToString(o["CommandLine"]);
                        AgenteRemoto a = Motor.AgentePorCaminho(exe, ProgramData) ?? Motor.AgentePorComando(cmd);
                        if (a == null && !string.IsNullOrEmpty(exe) && !DentroDe(exe, Windir))
                            try { if (new FileInfo(exe).Length < 64L * 1024 * 1024) a = Motor.AgentePorHash(Motor.Sha256(exe)); } catch { }
                        if (a == null) continue;
                        achados.Add(a);
                        if (!string.IsNullOrEmpty(exe)) arquivos.Add(exe);
                        string st = "DETECTADO";
                        if (Limpar)
                        {
                            try { Process p = Process.GetProcessById(pid); p.Kill(); p.WaitForExit(5000); st = "FINALIZADO"; }
                            catch (Exception ex) { st = "FALHA: " + ex.Message; }
                        }
                        Log("    Processo do agente remoto PID " + pid + " " + exe + " -> " + st, ConsoleColor.Red);
                        Add("Agente remoto", exe ?? ("PID " + pid), st, a.Nome + "; " + cmd);
                    }
            }
            catch { }

            // 4. Arquivos: pastas exclusivas do agente e instaladores em Temp/Downloads
            foreach (AgenteRemoto a in Motor.AgentesRemotos)
                foreach (string p in a.PastasProgramData)
                {
                    string pasta = Path.Combine(ProgramData, p);
                    if (!Directory.Exists(pasta)) continue;
                    achados.Add(a);
                    try { foreach (string f in Directory.GetFiles(pasta, "*", SearchOption.AllDirectories)) arquivos.Add(f); } catch { }
                }
            List<string> pastasUsuario = new List<string> { Path.Combine(Windir, "Temp") };
            try
            {
                foreach (string u in Directory.GetDirectories(Path.Combine(Path.GetPathRoot(Windir), "Users")))
                {
                    pastasUsuario.Add(Path.Combine(u, @"AppData\Local\Temp"));
                    pastasUsuario.Add(Path.Combine(u, "Downloads"));
                    pastasUsuario.Add(Path.Combine(u, "Desktop"));
                }
            }
            catch { }
            foreach (string d in pastasUsuario)
            {
                if (!Directory.Exists(d)) continue;
                try
                {
                    foreach (string f in Directory.GetFiles(d, "*.exe"))
                    {
                        AgenteRemoto a = Motor.AgentePorCaminho(f, ProgramData);
                        if (a == null)
                            try { if (new FileInfo(f).Length < 32L * 1024 * 1024) a = Motor.AgentePorHash(Motor.Sha256(f)); } catch { }
                        if (a != null) { achados.Add(a); arquivos.Add(f); }
                    }
                }
                catch { }
            }
            foreach (string f in arquivos)
            {
                if (!File.Exists(f)) continue;
                string st = Limpar ? ParaQuarentena(f) : "DETECTADO";
                Log("    Arquivo do agente remoto: " + f + " -> " + st, ConsoleColor.Red);
                string h = ""; try { h = "; SHA-256 " + Motor.Sha256(f); } catch { }
                Add("Agente remoto", f, st, "arquivo do agente de acesso remoto" + h);
            }
            if (Limpar)
                foreach (AgenteRemoto a in Motor.AgentesRemotos)
                    foreach (string p in a.PastasProgramData)
                        try
                        {
                            string pasta = Path.Combine(ProgramData, p);
                            if (Directory.Exists(pasta) && !Directory.EnumerateFiles(pasta, "*", SearchOption.AllDirectories).Any()) Directory.Delete(pasta, true);
                        }
                        catch { }

            // 5. "Programas e Recursos"
            VarrerDesinstalacaoAgente(achados);

            // 6. Conexao ativa com o servidor de comando e bloqueio no firewall
            try
            {
                foreach (TcpConnectionInformation c in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
                    foreach (AgenteRemoto a in Motor.AgentesRemotos)
                        if (a.Servidores.Contains(c.RemoteEndPoint.Address.ToString()))
                        {
                            achados.Add(a);
                            Log("    CONEXAO ATIVA com o servidor do golpe " + c.RemoteEndPoint + " (" + a.Nome + ")", ConsoleColor.Red);
                            Add("Agente remoto", c.RemoteEndPoint.ToString(), "CONEXAO_ATIVA", a.Nome + "; desconecte o PC da rede");
                        }
            }
            catch { }
            if (achados.Count == 0) return;
            FraudeBancariaDetectada = true;
            foreach (AgenteRemoto a in achados)
                foreach (string ip in a.Servidores)
                {
                    string regra = "AntiSynaptics - bloqueio " + ip;
                    string st = "RECOMENDADO";
                    if (Limpar)
                    {
                        if (RodarSaida("netsh.exe", "advfirewall firewall show rule name=\"" + regra + "\"") == 0) st = "JA_BLOQUEADO";
                        else
                        {
                            bool ok = RodarSaida("netsh.exe", "advfirewall firewall add rule name=\"" + regra + "\" dir=out action=block remoteip=" + ip) == 0;
                            ok &= RodarSaida("netsh.exe", "advfirewall firewall add rule name=\"" + regra + "\" dir=in action=block remoteip=" + ip) == 0;
                            st = ok ? "BLOQUEADO_NO_FIREWALL" : "FALHA ao criar a regra de firewall";
                        }
                    }
                    Log("    Servidor do golpe " + ip + " -> " + st, ConsoleColor.Red);
                    Add("Agente remoto", ip, st, "servidor de comando de " + a.Nome + "; bloqueie tambem no roteador");
                }
        }

        static void VarrerTarefasAgente(dynamic pasta, HashSet<string> arquivos, HashSet<AgenteRemoto> achados)
        {
            try
            {
                foreach (dynamic tarefa in pasta.GetTasks(1)) // 1 = incluir ocultas
                {
                    try
                    {
                        string nome = Convert.ToString(tarefa.Name);
                        AgenteRemoto a = Motor.AgentePorTarefa(nome);
                        string cmdTodos = "";
                        foreach (dynamic acao in tarefa.Definition.Actions)
                        {
                            if ((int)acao.Type != 0) continue;
                            string exe = Environment.ExpandEnvironmentVariables(Convert.ToString(acao.Path).Trim('"'));
                            string cmd = "\"" + exe + "\" " + Convert.ToString(acao.Arguments);
                            cmdTodos += cmd + " ";
                            AgenteRemoto ac = Motor.AgentePorComando(cmd) ?? Motor.AgentePorCaminho(exe, ProgramData);
                            if (ac != null || a != null) { arquivos.Add(exe); if (a == null) a = ac; }
                        }
                        if (a == null) continue;
                        achados.Add(a);
                        string st = "DETECTADO";
                        if (Limpar)
                        {
                            try { tarefa.Enabled = false; } catch { }
                            try { pasta.DeleteTask(nome, 0); st = "REMOVIDO"; }
                            catch (Exception ex) { st = "FALHA: " + ex.Message; }
                        }
                        Log("    Tarefa do agente remoto " + Convert.ToString(tarefa.Path) + " -> " + st, ConsoleColor.Red);
                        Add("Agente remoto", "Tarefa " + Convert.ToString(tarefa.Path), st, a.Nome + "; " + cmdTodos.Trim());
                    }
                    catch { }
                }
                foreach (dynamic sub in pasta.GetFolders(0)) VarrerTarefasAgente(sub, arquivos, achados);
            }
            catch { }
        }

        static void VarrerDesinstalacaoAgente(HashSet<AgenteRemoto> achados)
        {
            List<KeyValuePair<string, RegistryKey>> raizes = new List<KeyValuePair<string, RegistryKey>>();
            RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            raizes.Add(new KeyValuePair<string, RegistryKey>("HKLM", hklm));
            try
            {
                RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
                foreach (string sid in hku.GetSubKeyNames())
                    if (sid.StartsWith("S-1-5-21-") && !sid.EndsWith("_Classes"))
                        try { raizes.Add(new KeyValuePair<string, RegistryKey>("HKU\\" + sid, hku.OpenSubKey(sid))); } catch { }
            }
            catch { }
            string[] subs = { @"Software\Microsoft\Windows\CurrentVersion\Uninstall", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" };
            foreach (KeyValuePair<string, RegistryKey> rz in raizes)
            {
                if (rz.Value == null) continue;
                foreach (string sub in subs)
                {
                    RegistryKey k = Abrir(rz.Value, sub);
                    if (k == null) continue;
                    using (k)
                        foreach (string id in k.GetSubKeyNames())
                        {
                            string nome = "", editor = "";
                            try { using (RegistryKey e = k.OpenSubKey(id)) { nome = Convert.ToString(e.GetValue("DisplayName")); editor = Convert.ToString(e.GetValue("Publisher")); } } catch { continue; }
                            AgenteRemoto a = Motor.AgentePorDesinstalacao(nome, editor);
                            if (a == null) continue;
                            achados.Add(a);
                            string st = "DETECTADO";
                            if (Limpar)
                            {
                                try { k.DeleteSubKeyTree(id); st = "REMOVIDO"; }
                                catch (Exception ex) { st = "FALHA: " + ex.Message; }
                            }
                            Log("    \"" + nome + "\" em Programas e Recursos -> " + st, ConsoleColor.Red);
                            Add("Agente remoto", rz.Key + "\\" + sub + "\\" + id, st, a.Nome + "; " + nome + " / " + editor);
                        }
                }
            }
        }

        // Opcao [5] do menu: roda a investigacao de fraude bancaria (somente leitura) que acompanha
        // a ferramenta (scripts\ no pacote; scripts\triagem\ no repositorio).
        static void InvestigarFraude()
        {
            string dir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);
            string[] cands = {
                Path.Combine(dir, @"scripts\Investigar-Fraude-Bancaria.ps1"),
                Path.Combine(dir, @"..\scripts\triagem\Investigar-Fraude-Bancaria.ps1"),
                Path.Combine(dir, "Investigar-Fraude-Bancaria.ps1")
            };
            string ps1 = cands.FirstOrDefault(File.Exists);
            if (ps1 == null)
            {
                Cor(ConsoleColor.Red, "  Investigar-Fraude-Bancaria.ps1 nao encontrado. Use o pacote completo (.zip), com a pasta scripts\\.");
                return;
            }
            ProcessStartInfo psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -ExecutionPolicy Bypass -File \"" + Path.GetFullPath(ps1) + "\"");
            psi.UseShellExecute = false;
            using (Process p = Process.Start(psi)) p.WaitForExit();
        }
    }
}
