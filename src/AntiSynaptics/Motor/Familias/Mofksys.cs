// AntiSynaptics - familia Mofksys: stub VB6 "TJprojMain" colado na frente do original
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
        static readonly byte[] SigVb = Encoding.ASCII.GetBytes("MSVBVM60.DLL");
        static readonly byte[] SigTj = Encoding.Unicode.GetBytes("TJprojMain");
        static readonly byte[] SigMz = new byte[] { 0x4D, 0x5A };
        const int LeituraBusca = 2 * 1024 * 1024;

        // Identificacao: o PE principal importa MSVBVM60.DLL e tem "TJprojMain" nas informacoes de versao.
        // Original: o primeiro PE valido apos as secoes do stub. Tamanho: trailer > assinatura > fim do arquivo.
        static Resultado AnalisarMofksys(Stream st, byte[] b, int n, Pe p1, long len)
        {
            int fimStub = (int)Math.Min(p1.FimSecoes, n);
            if (IndexOf(b, fimStub, SigVb, 0) < 0 || IndexOf(b, fimStub, SigTj, 0) < 0) return null;

            Resultado r = new Resultado();
            r.Familia = "Mofksys";
            if (len > n)
            {
                byte[] b2 = new byte[(int)Math.Min(len, LeituraBusca)];
                st.Position = 0;
                n = LerTudo(st, b2, b2.Length);
                b = b2;
            }
            int off2 = -1;
            int pos = (int)Math.Min(p1.FimSecoes, n);
            while (true)
            {
                int k = IndexOf(b, n, SigMz, pos);
                if (k < 0) break;
                if (LerPe(b, n, k) != null) { off2 = k; break; }
                pos = k + 1;
            }
            if (off2 < 0)
            {
                r.Tipo = TipoArquivo.Componente;
                r.Detalhe = "componente do virus (stub sem programa original embutido)";
                return r;
            }
            Pe p2 = LerPe(b, n, off2);
            long restante = len - off2;
            long tam = -1;

            // 1) Trailer do virus: uint32 com o tamanho exato do original.
            int tTail = (int)Math.Min(128, restante);
            byte[] tail = new byte[tTail];
            st.Position = len - tTail;
            LerTudo(st, tail, tTail);
            for (int k = 4; k <= tTail; k++)
            {
                long v = BitConverter.ToUInt32(tail, tTail - k);
                if (v > 0 && v == restante - k) { tam = v; r.Detalhe = "tamanho pelo trailer do virus"; break; }
            }
            // 2) Assinatura digital (sempre o ultimo bloco de um PE assinado).
            if (tam < 0 && p2.CertTam > 0 && p2.CertOff + p2.CertTam <= restante)
            {
                tam = p2.CertOff + p2.CertTam;
                r.Detalhe = "tamanho pela assinatura digital";
            }
            // 3) Ultimo recurso: tudo ate o fim do arquivo.
            if (tam < 0)
            {
                tam = restante;
                r.Detalhe = "tamanho estimado (sem trailer nem assinatura) - conferir o programa";
            }
            if (tam < p2.FimSecoes) r.Detalhe += "; ATENCAO: menor que as secoes do PE";
            r.Tipo = TipoArquivo.Infectado;
            r.OffsetOriginal = off2;
            r.TamanhoOriginal = tam;
            return r;
        }
    }
}
