// AntiSynaptics - familia Nitol (DDoS:Win32/Nitol): lpk.dll falso e robo DDoS. Nao ha original.
using System;
using System.IO;
using System.Text;

namespace AntiSynaptics
{
    public static partial class Motor
    {
        // lpk.dll falso (47.104 bytes, oculto+sistema+somente leitura) colocado ao lado de .exe para
        // sequestro de DLL; repassa as funcoes ao lpk.dll verdadeiro, grava a carga hrl*.TMP e se
        // espalha copiando-se para pastas com .exe e para dentro de .rar (usando o WinRAR do PC).
        // A carga instala o servico falso "Distribu??? Transaction Coordinator Service" (robo DDoS).
        // O lpk.dll verdadeiro do Windows (System32/SysWOW64, 2.560 a 3.072 bytes) nao tem nada disso.
        const int MaxTamanhoNitol = 256 * 1024;   // amostras reais: 47 KB (lpk.dll) e 39 KB (carga)

        static readonly byte[][] NitolRar = {
            Encoding.Unicode.GetBytes("cmd /c %s vb \"%s\" lpk.dll"),
            Encoding.Unicode.GetBytes("\"%s\" a -r -ep1\"%s\" \"%s\" \"%s\\lpk.dll\"")
        };
        static readonly byte[] NitolLpkInit = Encoding.ASCII.GetBytes("LpkInitialize");
        static readonly byte[] NitolLpkTab = Encoding.ASCII.GetBytes("LpkTabbedTextOut");
        static readonly byte[] NitolServico = Encoding.ASCII.GetBytes("Transaction Coordinator Service");
        static readonly byte[] NitolDispatcher = Encoding.ASCII.GetBytes("StartServiceCtrlDispatcherA");
        static readonly byte[] NitolDdos = Encoding.ASCII.GetBytes("GET ^&&%$%$^%$#^&**");
        static readonly byte[] DosStub = Encoding.ASCII.GetBytes("This program cannot be run in DOS mode");

        // Nomes de arquivo que o Nitol usa (a varredura inclui estes alem das extensoes de executavel).
        public static bool NomeNitol(string caminho)
        {
            string f = Path.GetFileName(caminho).ToLowerInvariant();
            return f == "lpk.dll" || f == "usp10.dll" || (f.StartsWith("hrl") && f.EndsWith(".tmp"));
        }

        static bool Tem(byte[] b, int n, byte[] s) { return IndexOf(b, n, s, 0) >= 0; }

        static Resultado AnalisarNitol(Stream st, byte[] b, int n, Pe pe, long len)
        {
            if (len > MaxTamanhoNitol) return null;
            bool rar = Tem(b, n, NitolRar[0]) || Tem(b, n, NitolRar[1]);
            bool bot = Tem(b, n, NitolServico) && Tem(b, n, NitolDispatcher);
            bool ddos = Tem(b, n, NitolDdos);
            if (!rar && !bot && !ddos) return null;

            Resultado r = new Resultado();
            r.Familia = "Nitol";
            r.Tipo = TipoArquivo.Componente;
            bool lpk = Tem(b, n, NitolLpkInit) && Tem(b, n, NitolLpkTab);
            int dos = 0;
            for (int i = IndexOf(b, n, DosStub, 0); i >= 0; i = IndexOf(b, n, DosStub, i + 1)) dos++;
            if (pe.Dll && lpk && rar && dos >= 2)
            {
                r.Detalhe = "lpk.dll falso (sequestrador de DLL com a carga embutida)";
                return r;
            }
            if ((rar ? 1 : 0) + (bot ? 1 : 0) + (ddos ? 1 : 0) >= 2)
            {
                r.Detalhe = "robo DDoS / executavel do servico falso";
                return r;
            }
            return null;
        }
    }
}
