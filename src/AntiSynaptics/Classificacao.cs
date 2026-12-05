// AntiSynaptics - classificacao de arquivos referenciados e locais suspeitos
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
        // Classifica um executavel: "Componente" (remover), "Infectado" (restaurar) ou null.
        static string Classificar(string p)
        {
            if (string.IsNullOrEmpty(p)) return null;
            string c;
            if (CacheClass.TryGetValue(p, out c)) return c;
            c = null;
            try
            {
                if (File.Exists(p))
                {
                    Resultado r = Motor.AnalisarArquivo(p);
                    if (r.Tipo == TipoArquivo.Componente) c = "Componente";
                    else if (r.Tipo == TipoArquivo.Infectado) c = "Infectado";
                    else if (LocalSuspeito(p) && Motor.AssinaturaValida(p) == null) c = "Componente";
                }
            }
            catch { }
            CacheClass[p] = c;
            return c;
        }

        static bool DentroDe(string p, string pasta)
        {
            return p.Equals(pasta, StringComparison.OrdinalIgnoreCase) ||
                   p.StartsWith(pasta.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        }

        // Locais onde estes virus se instalam e onde o Windows nunca tem executaveis.
        static bool LocalSuspeito(string p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            try
            {
                p = Path.GetFullPath(p);
                foreach (string ps in PastasSynaptics) if (DentroDe(p, ps)) return true;
                if (Path.GetFileName(p).StartsWith("~$cache1", StringComparison.OrdinalIgnoreCase)) return true;
                string ext = Path.GetExtension(p).ToLowerInvariant();
                if (ext != ".exe" && ext != ".scr" && ext != ".com" && ext != ".pif") return false;
                string dir = Path.GetDirectoryName(p);
                if (DentroDe(dir, Path.Combine(Windir, "Resources"))) return true;   // Mofksys
                if (dir.Equals(Path.Combine(Windir, "System"), StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }
            return false;
        }

        static string CaminhoDoComando(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd)) return null;
            string c = Environment.ExpandEnvironmentVariables(cmd.Trim());
            if (c.StartsWith("\""))
            {
                int f = c.IndexOf('"', 1);
                if (f > 1) return c.Substring(1, f - 1);
            }
            Match m = Regex.Match(c, @"^(.+?\.(exe|scr|com|pif|bat|cmd))(\s|,|$)", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value;
            return c.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)[0];
        }
    }
}
