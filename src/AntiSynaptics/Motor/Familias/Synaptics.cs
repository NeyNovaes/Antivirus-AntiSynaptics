// AntiSynaptics - familia Synaptics (XRed): original no recurso RCDATA "EXERESX"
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
        // Identificacao: recursos RCDATA "EXERESX" junto com "EXEVSNX", "XLSM" ou "KBHKS".
        // Original: o proprio recurso EXERESX. Se estiver vazio/invalido, e o Synaptics.exe (Componente).
        static Resultado AnalisarSynaptics(Stream st, byte[] cabecalho, int nCabecalho, Pe pe, long len)
        {
            Dictionary<string, long[]> rc = LerRcdata(st, pe);
            if (rc == null || !rc.ContainsKey("EXERESX") ||
                !(rc.ContainsKey("EXEVSNX") || rc.ContainsKey("XLSM") || rc.ContainsKey("KBHKS")))
                return null;

            Resultado r = new Resultado();
            r.Familia = "Synaptics";
            long[] e = rc["EXERESX"];
            if (e[0] > 0 && e[1] >= 1024 && e[0] + e[1] <= len)
            {
                byte[] h = new byte[(int)Math.Min(e[1], 64 * 1024)];
                st.Position = e[0];
                int n = LerTudo(st, h, h.Length);
                if (LerPe(h, n, 0) != null)
                {
                    r.Tipo = TipoArquivo.Infectado;
                    r.OffsetOriginal = e[0];
                    r.TamanhoOriginal = e[1];
                    r.Detalhe = "original no recurso EXERESX";
                    return r;
                }
            }
            r.Tipo = TipoArquivo.Componente;
            r.Detalhe = "Synaptics.exe (virus sem programa original embutido)";
            return r;
        }
    }
}
