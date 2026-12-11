// AntiSynaptics - listagem de arquivos, hash e substituicao no reinicio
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

        // Lista arquivos com as extensoes dadas (e os nomes usados pelo Nitol: lpk.dll, usp10.dll,
        // hrl*.tmp), recursivamente, ignorando links/junctions.
        public static List<string> ListarArquivos(string raiz, IList<string> ignorar, ICollection<string> extensoes)
        {
            List<string> res = new List<string>();
            Stack<string> pilha = new Stack<string>();
            pilha.Push(raiz);
            while (pilha.Count > 0)
            {
                string d = pilha.Pop();
                bool pular = false;
                foreach (string ig in ignorar)
                    if (ig.Length > 0 && d.StartsWith(ig, StringComparison.OrdinalIgnoreCase)) { pular = true; break; }
                if (pular) continue;
                try
                {
                    foreach (string f in Directory.GetFiles(d))
                        if (extensoes.Contains(Path.GetExtension(f).ToLowerInvariant()) || NomeNitol(f)) res.Add(f);
                }
                catch { }
                try
                {
                    foreach (string s in Directory.GetDirectories(d))
                    {
                        try { if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0) continue; }
                        catch { continue; }
                        pilha.Push(s);
                    }
                }
                catch { }
            }
            return res;
        }

        public static string Sha256(string caminho)
        {
            using (FileStream fs = Abrir(caminho))
            using (SHA256 h = SHA256.Create())
            {
                byte[] d = h.ComputeHash(fs);
                StringBuilder sb = new StringBuilder();
                foreach (byte x in d) sb.Append(x.ToString("X2"));
                return sb.ToString();
            }
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool MoveFileEx(string existente, string novo, int flags);

        // Agenda substituicao (ou exclusao, se alvo = null) para o proximo reinicio.
        public static bool SubstituirNoReinicio(string novo, string alvo)
        {
            return MoveFileEx(novo, alvo, 0x1 | 0x4); // REPLACE_EXISTING | DELAY_UNTIL_REBOOT
        }
    }
}
