// AntiSynaptics - fase 2: inicializacao automatica e configuracoes alteradas pelos virus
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
        // 2. Persistencia e configuracoes alteradas ------------------------------
        static void FasePersistencia(HashSet<string> componentes)
        {
            Log("2/5 Verificando inicializacao automatica e configuracoes alteradas...", ConsoleColor.Cyan);
            string[] chaves = {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
            };
            List<KeyValuePair<string, RegistryKey>> raizes = new List<KeyValuePair<string, RegistryKey>>();
            raizes.Add(new KeyValuePair<string, RegistryKey>("HKLM", RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)));
            List<KeyValuePair<string, RegistryKey>> usuarios = new List<KeyValuePair<string, RegistryKey>>();
            RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
            foreach (string sid in hku.GetSubKeyNames())
            {
                if (!Regex.IsMatch(sid, @"^S-1-5-21-[\d-]+$")) continue;
                try { usuarios.Add(new KeyValuePair<string, RegistryKey>("HKU\\" + sid, hku.OpenSubKey(sid))); } catch { }
            }
            raizes.AddRange(usuarios);

            foreach (KeyValuePair<string, RegistryKey> rz in raizes)
            {
                if (rz.Value == null) continue;
                foreach (string ch in chaves)
                {
                    RegistryKey k = Abrir(rz.Value, ch);
                    if (k == null) continue;
                    using (k)
                    {
                        foreach (string nome in k.GetValueNames())
                        {
                            string val = Convert.ToString(k.GetValue(nome));
                            string alvo = CaminhoDoComando(val);
                            string cl = Classificar(alvo);
                            bool nomeSyn = nome.Equals("Synaptics Pointing Device Driver", StringComparison.OrdinalIgnoreCase);
                            if (cl == null && !LocalSuspeito(alvo) && !nomeSyn) continue;
                            string loc = rz.Key + "\\" + ch + "\\" + nome;
                            if (cl == "Infectado" && !nomeSyn)
                            {
                                Add("Registro", loc, "MANTIDO", "aponta para programa infectado (sera restaurado): " + alvo);
                                continue;
                            }
                            if (alvo != null) componentes.Add(alvo);
                            string st = "DETECTADO";
                            if (Limpar)
                            {
                                try { k.DeleteValue(nome); st = "REMOVIDO"; }
                                catch (Exception ex) { st = "FALHA: " + ex.Message; }
                            }
                            Log("  Registro " + loc + " = " + val + " -> " + st, ConsoleColor.Yellow);
                            Add("Registro", loc, st, val);
                        }
                    }
                }
            }

            // Winlogon Shell / Userinit
            string wl = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey k = Abrir(hklm, wl))
            {
                if (k != null)
                {
                    Dictionary<string, string> padrao = new Dictionary<string, string>();
                    padrao["Shell"] = "explorer.exe";
                    padrao["Userinit"] = Path.Combine(Windir, "system32") + "\\userinit.exe,";
                    foreach (string nome in padrao.Keys)
                    {
                        string val = Convert.ToString(k.GetValue(nome));
                        if (string.IsNullOrEmpty(val)) continue;
                        bool ruim = false;
                        foreach (string parte in val.Split(','))
                        {
                            string alvo = CaminhoDoComando(parte);
                            if (string.IsNullOrEmpty(alvo)) continue;
                            if (!alvo.Contains("\\"))
                            {
                                string a1 = Path.Combine(Windir, alvo);
                                alvo = File.Exists(a1) ? a1 : Path.Combine(Windir, "System32", alvo);
                            }
                            if (Classificar(alvo) == "Componente" || LocalSuspeito(alvo)) { ruim = true; componentes.Add(alvo); }
                        }
                        if (!ruim) continue;
                        string st = "DETECTADO";
                        if (Limpar)
                        {
                            try { k.SetValue(nome, padrao[nome], RegistryValueKind.String); st = "RESTAURADO_PADRAO"; }
                            catch (Exception ex) { st = "FALHA: " + ex.Message; }
                        }
                        Log("  Winlogon " + nome + " = " + val + " -> " + st, ConsoleColor.Yellow);
                        Add("Registro", "HKLM\\" + wl + "\\" + nome, st, val);
                    }
                }
            }

            // Office: a macro do Synaptics libera todas as macros (VBAWarnings = 1).
            foreach (KeyValuePair<string, RegistryKey> u in usuarios)
            {
                if (u.Value == null) continue;
                RegistryKey office = Abrir(u.Value, @"Software\Microsoft\Office");
                if (office == null) continue;
                using (office)
                {
                    foreach (string ver in office.GetSubKeyNames())
                    {
                        if (!Regex.IsMatch(ver, @"^\d+\.\d+$")) continue;
                        foreach (string app in new[] { "Excel", "Word" })
                        {
                            RegistryKey sec = Abrir(office, ver + "\\" + app + "\\Security");
                            if (sec == null) continue;
                            using (sec)
                            {
                                object v = sec.GetValue("VBAWarnings");
                                if (v == null || Convert.ToString(v) != "1") continue;
                                string loc = u.Key + "\\Software\\Microsoft\\Office\\" + ver + "\\" + app + "\\Security\\VBAWarnings";
                                string st = "DETECTADO";
                                if (Limpar)
                                {
                                    try { sec.SetValue("VBAWarnings", 2, RegistryValueKind.DWord); st = "RESTAURADO_PADRAO"; }
                                    catch (Exception ex) { st = "FALHA: " + ex.Message; }
                                }
                                Log("  " + loc + " = 1 (todas as macros liberadas) -> " + st, ConsoleColor.Yellow);
                                Add("Registro", loc, st, "macros liberadas sem aviso; padrao = 2 (desabilitar com notificacao)");
                            }
                        }
                    }
                }
            }

            // Tarefas agendadas (via COM Schedule.Service)
            try
            {
                Type t = Type.GetTypeFromProgID("Schedule.Service");
                dynamic svc = Activator.CreateInstance(t);
                svc.Connect();
                VarrerPastaTarefas(svc.GetFolder("\\"), componentes);
            }
            catch (Exception ex) { Log("  Nao foi possivel ler as tarefas agendadas: " + ex.Message, ConsoleColor.DarkYellow); }
        }

        static RegistryKey Abrir(RegistryKey raiz, string sub)
        {
            try { return raiz.OpenSubKey(sub, Limpar); } catch { }
            try { return raiz.OpenSubKey(sub, false); } catch { }
            return null;
        }

        static void VarrerPastaTarefas(dynamic pasta, HashSet<string> componentes)
        {
            try
            {
                foreach (dynamic tarefa in pasta.GetTasks(1)) // 1 = incluir ocultas
                {
                    try
                    {
                        foreach (dynamic acao in tarefa.Definition.Actions)
                        {
                            if ((int)acao.Type != 0) continue; // 0 = executar programa
                            string exe = Convert.ToString(acao.Path);
                            string args = Convert.ToString(acao.Arguments);
                            string alvo = CaminhoDoComando("\"" + exe.Trim('"') + "\"");
                            if (Classificar(alvo) != "Componente" && !LocalSuspeito(alvo)) continue;
                            componentes.Add(alvo);
                            string nomeT = Convert.ToString(tarefa.Path);
                            string st = "DETECTADO";
                            if (Limpar)
                            {
                                try { pasta.DeleteTask(Convert.ToString(tarefa.Name), 0); st = "REMOVIDO"; }
                                catch (Exception ex) { st = "FALHA: " + ex.Message; }
                            }
                            Log("  Tarefa " + nomeT + " -> " + exe + " " + args + " -> " + st, ConsoleColor.Yellow);
                            Add("Tarefa", nomeT, st, exe + " " + args);
                            break;
                        }
                    }
                    catch { }
                }
                foreach (dynamic sub in pasta.GetFolders(0)) VarrerPastaTarefas(sub, componentes);
            }
            catch { }
        }
    }
}
