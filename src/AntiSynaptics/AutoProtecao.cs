// AntiSynaptics - protecao da propria ferramenta e informacoes de processos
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
        static bool AutoVerificacao()
        {
            string eu = Assembly.GetExecutingAssembly().Location;
            Resultado r = Motor.AnalisarArquivo(eu);
            // O Synaptics roda o original como "._cache_<nome>.exe": se meu nome e esse, fui infectado.
            if (r.Tipo != TipoArquivo.Limpo || Path.GetFileName(eu).StartsWith("._cache_", StringComparison.OrdinalIgnoreCase))
            {
                Cor(ConsoleColor.Red, "!!! ESTA COPIA DO AntiSynaptics ESTA ADULTERADA/INFECTADA. NAO USE. !!!");
                Cor(ConsoleColor.Red, "    Apague-a e copie novamente da midia original protegida contra gravacao.");
                return false;
            }
            string pai = CaminhoProcessoPai();
            if (pai != null)
            {
                Resultado rp = Motor.AnalisarArquivo(pai);
                if (rp.Tipo == TipoArquivo.Infectado || rp.Tipo == TipoArquivo.Componente)
                {
                    Cor(ConsoleColor.Red, "!!! O AntiSynaptics foi aberto por um arquivo infectado (" + rp.Familia + "):");
                    Cor(ConsoleColor.Red, "    " + pai);
                    Cor(ConsoleColor.Red, "    A copia usada foi infectada. Use a copia da midia original protegida.");
                    return false;
                }
            }
            try { Console.WriteLine("  SHA-256 desta copia: " + Motor.Sha256(eu)); } catch { }
            Console.WriteLine("  (compare com o arquivo SHA256.txt da midia original)");

            string dir = Path.GetDirectoryName(eu);
            string teste = Path.Combine(dir, ".teste_gravacao_" + Guid.NewGuid().ToString("N"));
            try
            {
                File.WriteAllText(teste, "x");
                File.Delete(teste);
                Cor(ConsoleColor.Yellow, "  AVISO: a midia/pasta desta ferramenta ACEITA GRAVACAO.");
                Cor(ConsoleColor.Yellow, "  Para ficar imune, use pendrive com trava fisica ou CD/DVD.");
            }
            catch
            {
                Cor(ConsoleColor.Green, "  Midia protegida contra gravacao: OK.");
            }
            return true;
        }

        static string CaminhoProcessoPai()
        {
            try
            {
                int pid = Process.GetCurrentProcess().Id;
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ParentProcessId FROM Win32_Process WHERE ProcessId=" + pid))
                {
                    foreach (ManagementObject o in s.Get())
                        return CaminhoProcesso(Convert.ToInt32(o["ParentProcessId"]));
                }
            }
            catch { }
            return null;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(int acesso, bool herdar, int pid);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder nome, ref int tam);

        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);

        static string CaminhoProcesso(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (h == IntPtr.Zero) return null;
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int tam = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref tam) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }

        static bool EhAdmin()
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }
}
