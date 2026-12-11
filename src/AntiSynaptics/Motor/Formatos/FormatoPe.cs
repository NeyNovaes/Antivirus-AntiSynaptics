// AntiSynaptics - leitura do formato PE (executaveis do Windows) e de seus recursos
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
        class Secao { public string Nome = ""; public long VA, VS, Raw, RS; }

        class Pe
        {
            public long FimSecoes, CertOff, CertTam, RsrcRva, RsrcTam;
            public bool Dll;   // IMAGE_FILE_DLL nas caracteristicas do cabecalho
            public List<Secao> Secoes = new List<Secao>();
        }

        static int IndexOf(byte[] b, int n, byte[] s, int inicio)
        {
            for (int i = Math.Max(0, inicio); i <= n - s.Length; i++)
            {
                if (b[i] != s[0]) continue;
                int j = 1;
                for (; j < s.Length; j++) if (b[i + j] != s[j]) break;
                if (j == s.Length) return i;
            }
            return -1;
        }

        static Pe LerPe(byte[] b, int n, int off)
        {
            if (off < 0 || off + 0x40 > n || b[off] != 0x4D || b[off + 1] != 0x5A) return null;
            int lf = BitConverter.ToInt32(b, off + 0x3C);
            if (lf < 4 || lf > 0x10000) return null;
            int pe = off + lf;
            if (pe + 24 > n) return null;
            if (b[pe] != 0x50 || b[pe + 1] != 0x45 || b[pe + 2] != 0 || b[pe + 3] != 0) return null;
            int nsec = BitConverter.ToUInt16(b, pe + 6);
            int opt = BitConverter.ToUInt16(b, pe + 20);
            if (nsec == 0 || nsec > 96 || opt < 96) return null;
            int magic = BitConverter.ToUInt16(b, pe + 24);
            if (magic != 0x10B && magic != 0x20B) return null;
            int numDirOff = (magic == 0x20B) ? pe + 24 + 108 : pe + 24 + 92;
            int dd = (magic == 0x20B) ? pe + 24 + 112 : pe + 24 + 96;
            int so = pe + 24 + opt;
            if (so + 40 * nsec > n) return null;
            Pe r = new Pe();
            r.Dll = (BitConverter.ToUInt16(b, pe + 22) & 0x2000) != 0;
            for (int i = 0; i < nsec; i++)
            {
                int s = so + 40 * i;
                Secao sc = new Secao();
                sc.Nome = Encoding.ASCII.GetString(b, s, 8).TrimEnd('\0');
                sc.VS = BitConverter.ToUInt32(b, s + 8);
                sc.VA = BitConverter.ToUInt32(b, s + 12);
                sc.RS = BitConverter.ToUInt32(b, s + 16);
                sc.Raw = BitConverter.ToUInt32(b, s + 20);
                r.Secoes.Add(sc);
                if (sc.RS > 0 && sc.Raw + sc.RS > r.FimSecoes) r.FimSecoes = sc.Raw + sc.RS;
            }
            uint numDirs = (numDirOff + 4 <= n) ? BitConverter.ToUInt32(b, numDirOff) : 0;
            if (numDirs > 2 && dd + 24 <= n)
            {
                r.RsrcRva = BitConverter.ToUInt32(b, dd + 16);
                r.RsrcTam = BitConverter.ToUInt32(b, dd + 20);
            }
            if (numDirs > 4 && dd + 40 <= n)
            {
                r.CertOff = BitConverter.ToUInt32(b, dd + 32);
                r.CertTam = BitConverter.ToUInt32(b, dd + 36);
            }
            return r;
        }

        static long RvaParaOffset(Pe pe, long rva)
        {
            foreach (Secao s in pe.Secoes)
                if (rva >= s.VA && rva < s.VA + Math.Max(s.VS, s.RS)) return rva - s.VA + s.Raw;
            return -1;
        }

        static int LerTudo(Stream st, byte[] buf, int qtd)
        {
            int total = 0;
            while (total < qtd)
            {
                int lidos = st.Read(buf, total, qtd - total);
                if (lidos <= 0) break;
                total += lidos;
            }
            return total;
        }

        // Le os recursos RCDATA nomeados: nome -> {offset no arquivo, tamanho}.
        static Dictionary<string, long[]> LerRcdata(Stream st, Pe pe)
        {
            try
            {
                if (pe.RsrcRva == 0) return null;
                long baseOff = RvaParaOffset(pe, pe.RsrcRva);
                if (baseOff < 0 || baseOff >= st.Length) return null;
                int tam = (int)Math.Min(Math.Min(Math.Max(pe.RsrcTam, 4096), 512 * 1024), st.Length - baseOff);
                byte[] b = new byte[tam];
                st.Position = baseOff;
                int n = LerTudo(st, b, tam);
                Dictionary<string, long[]> res = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
                int tipoDir = -1;
                int qtd = BitConverter.ToUInt16(b, 12) + BitConverter.ToUInt16(b, 14);
                for (int i = 0; i < qtd && 16 + 8 * i + 8 <= n; i++)
                {
                    uint id = BitConverter.ToUInt32(b, 16 + 8 * i);
                    uint d = BitConverter.ToUInt32(b, 16 + 8 * i + 4);
                    if (id == 10 && (d & 0x80000000) != 0) { tipoDir = (int)(d & 0x7FFFFFFF); break; }
                }
                if (tipoDir < 0 || tipoDir + 16 > n) return res;
                qtd = BitConverter.ToUInt16(b, tipoDir + 12) + BitConverter.ToUInt16(b, tipoDir + 14);
                for (int i = 0; i < qtd; i++)
                {
                    int e = tipoDir + 16 + 8 * i;
                    if (e + 8 > n) break;
                    uint id = BitConverter.ToUInt32(b, e);
                    uint d = BitConverter.ToUInt32(b, e + 4);
                    if ((id & 0x80000000) == 0 || (d & 0x80000000) == 0) continue;
                    int no = (int)(id & 0x7FFFFFFF);
                    if (no + 2 > n) continue;
                    int nl = BitConverter.ToUInt16(b, no);
                    if (no + 2 + nl * 2 > n) continue;
                    string nome = Encoding.Unicode.GetString(b, no + 2, nl * 2);
                    int langDir = (int)(d & 0x7FFFFFFF);
                    if (langDir + 24 > n) continue;
                    uint d2 = BitConverter.ToUInt32(b, langDir + 16 + 4);
                    if ((d2 & 0x80000000) != 0) continue;
                    int de = (int)d2;
                    if (de + 8 > n) continue;
                    long rva = BitConverter.ToUInt32(b, de);
                    long sz = BitConverter.ToUInt32(b, de + 4);
                    res[nome] = new long[] { RvaParaOffset(pe, rva), sz };
                }
                return res;
            }
            catch { return null; }
        }
    }
}
