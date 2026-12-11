// AntiSynaptics - fase 3: arquivos dos virus em locais tipicos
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
        // 3. Arquivos do virus em locais tipicos ----------------------------------
        static void FaseComponentes(HashSet<string> componentes)
        {
            Log("3/5 Verificando arquivos dos virus em locais tipicos...", ConsoleColor.Cyan);
            HashSet<string> locais = new HashSet<string>(componentes, StringComparer.OrdinalIgnoreCase);

            // Mofksys
            string res = Path.Combine(Windir, "Resources");
            if (Directory.Exists(res))
                foreach (string f in Motor.ListarArquivos(res, new string[0], ExtExe)) locais.Add(f);
            string sys = Path.Combine(Windir, "System");
            if (Directory.Exists(sys))
                try { foreach (string f in Directory.GetFiles(sys, "*.exe")) locais.Add(f); } catch { }

            // Synaptics: pasta inteira (Synaptics.exe, RCX*.tmp, ini...) e ~$cache1 nas pastas Temp
            foreach (string ps in PastasSynaptics)
                if (Directory.Exists(ps))
                    try { foreach (string f in Directory.GetFiles(ps, "*", SearchOption.AllDirectories)) locais.Add(f); } catch { }
            List<string> temps = new List<string> { Path.Combine(Windir, "Temp") };
            try
            {
                string usuarios = Path.Combine(Path.GetPathRoot(Windir), "Users");
                foreach (string u in Directory.GetDirectories(usuarios))
                    temps.Add(Path.Combine(u, @"AppData\Local\Temp"));
            }
            catch { }
            foreach (string t in temps)
                if (Directory.Exists(t))
                    try
                    {
                        foreach (string f in Directory.GetFiles(t, "~$cache1*")) locais.Add(f);
                        foreach (string f in Directory.GetFiles(t, "hrl*.tmp")) locais.Add(f);   // carga do Nitol
                    }
                    catch { }

            // Neshta: %windir%\svchost.com (e outros .com na pasta do Windows), directx.sys,
            // tmp5023.tmp e a pasta 3582-490 nas pastas Temp.
            HashSet<string> extrasNeshta = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try { foreach (string f in Directory.GetFiles(Windir, "*.com")) locais.Add(f); } catch { }
            extrasNeshta.Add(Path.Combine(Windir, "directx.sys"));
            foreach (string t in temps)
            {
                extrasNeshta.Add(Path.Combine(t, "tmp5023.tmp"));
                string p3582 = Path.Combine(t, "3582-490");
                if (Directory.Exists(p3582))
                    try { foreach (string f in Directory.GetFiles(p3582, "*", SearchOption.AllDirectories)) extrasNeshta.Add(f); } catch { }
            }
            locais.UnionWith(extrasNeshta);

            foreach (string p in locais)
            {
                if (string.IsNullOrEmpty(p) || !File.Exists(p)) continue;
                bool pastaSyn = PastasSynaptics.Any(ps => DentroDe(p, ps)) ||
                                Path.GetFileName(p).StartsWith("~$cache1", StringComparison.OrdinalIgnoreCase) ||
                                extrasNeshta.Contains(p);
                if (!pastaSyn && Classificar(p) != "Componente") continue;
                if (!AssociacaoExeOk && p.EndsWith(".com", StringComparison.OrdinalIgnoreCase))
                {
                    Log("  " + p + " -> MANTIDO: a associacao dos .exe ainda aponta para ele (remover agora impediria abrir programas)", ConsoleColor.Red);
                    Add("Componente", p, "MANTIDO", "associacao dos .exe nao foi corrigida");
                    continue;
                }
                string st = Limpar ? ParaQuarentena(p) : "DETECTADO";
                Log("  Arquivo do virus: " + p + " -> " + st, ConsoleColor.Yellow);
                Add("Componente", p, st, "");
            }
            if (Limpar)
            {
                foreach (string ps in PastasSynaptics)
                    try { if (Directory.Exists(ps) && !Directory.EnumerateFileSystemEntries(ps).Any()) Directory.Delete(ps); } catch { }
                foreach (string t in temps)
                    try { string p3582 = Path.Combine(t, "3582-490"); if (Directory.Exists(p3582) && !Directory.EnumerateFileSystemEntries(p3582, "*", SearchOption.AllDirectories).Any(e => File.Exists(e))) Directory.Delete(p3582, true); } catch { }
            }
        }
    }
}
