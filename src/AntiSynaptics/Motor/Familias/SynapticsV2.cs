// AntiSynaptics - familia Synaptics V2: crypter em C++ com o worm V1 cifrado na secao ".EBSS"
using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace AntiSynaptics
{
    public static partial class Motor
    {
        // Estrutura (versao "Synaptics Pointing Device Driver 1.0.0.4"):
        //   secao ".EBSS" = zlib( cabecalho + V1 completo ), cifrada com XOR pela sequencia de
        //   rand() do Microsoft C (s = s * 214013 + 2531011; byte ^= (s >> 16) & 0xFF).
        //   A semente e o proprio tamanho da secao (virtual ou em disco), entao a chave esta
        //   sempre dentro do arquivo.
        //   Depois de decifrar e descomprimir: DWORDs a = [0x100], b = [0x120], c = [0x124];
        //   o V1 comeca em 0x128 + a + b e tem c bytes. O V1 contem o original no EXERESX,
        //   que e tratado pela familia Synaptics na camada seguinte.
        static readonly string[] SecoesPadrao = { ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".tls", ".pdata", ".bss" };
        const int CabecalhoV2 = 0x128;

        static void XorMsvc(byte[] buf, int n, uint semente)
        {
            uint s = semente;
            for (int i = 0; i < n; i++)
            {
                s = unchecked(s * 214013u + 2531011u);
                buf[i] ^= (byte)((s >> 16) & 0xFF);
            }
        }

        static bool CabecalhoZlib(byte a, byte b)
        {
            return a == 0x78 && ((a << 8) | b) % 31 == 0;
        }

        // Secoes candidatas: ".EBSS" primeiro, depois qualquer nome fora do padrao.
        static System.Collections.Generic.IEnumerable<Secao> CandidatasV2(Pe pe)
        {
            foreach (Secao s in pe.Secoes) if (s.Nome == ".EBSS") yield return s;
            foreach (Secao s in pe.Secoes)
                if (s.Nome != ".EBSS" && Array.IndexOf(SecoesPadrao, s.Nome) < 0) yield return s;
        }

        // Decifra e descomprime a secao; devolve o V1 interno ou null.
        static byte[] DesembrulharV2(Stream st, Pe pe, long len, out string secao)
        {
            secao = null;
            foreach (Secao s in CandidatasV2(pe))
            {
                foreach (long semente in new[] { s.VS, s.RS })
                {
                    long n = Math.Min(semente, s.RS);
                    if (n < 16 || s.Raw + n > len || n > 256L * 1024 * 1024) continue;
                    byte[] dois = new byte[2];
                    st.Position = s.Raw;
                    if (LerTudo(st, dois, 2) < 2) continue;
                    XorMsvc(dois, 2, (uint)semente);
                    if (!CabecalhoZlib(dois[0], dois[1])) continue;

                    byte[] cifrado = new byte[n];
                    st.Position = s.Raw;
                    if (LerTudo(st, cifrado, (int)n) < n) continue;
                    XorMsvc(cifrado, (int)n, (uint)semente);
                    byte[] saida;
                    try
                    {
                        MemoryStream m = new MemoryStream();
                        using (DeflateStream z = new DeflateStream(new MemoryStream(cifrado, 2, (int)n - 2), CompressionMode.Decompress))
                            z.CopyTo(m);
                        saida = m.ToArray();
                    }
                    catch (InvalidDataException) { continue; }

                    byte[] v1 = RecortarV1(saida);
                    if (v1 != null) { secao = s.Nome; return v1; }
                }
            }
            return null;
        }

        static byte[] RecortarV1(byte[] o)
        {
            if (o.Length >= CabecalhoV2)
            {
                long a = BitConverter.ToUInt32(o, 0x100), b = BitConverter.ToUInt32(o, 0x120), c = BitConverter.ToUInt32(o, 0x124);
                long ini = CabecalhoV2 + a + b;
                if (ini + 2 <= o.Length && o[ini] == 0x4D && o[ini + 1] == 0x5A && ini + c <= o.Length && c >= 1024)
                {
                    byte[] r = new byte[c];
                    Buffer.BlockCopy(o, (int)ini, r, 0, (int)c);
                    return r;
                }
            }
            // Variante sem o cabecalho esperado: procura o stub Delphi ("MZP")
            int i = IndexOf(o, o.Length, new byte[] { 0x4D, 0x5A, 0x50 }, CabecalhoV2);
            if (i < 0) return null;
            byte[] resto = new byte[o.Length - i];
            Buffer.BlockCopy(o, i, resto, 0, resto.Length);
            return LerPe(resto, resto.Length, 0) != null ? resto : null;
        }

        static Resultado AnalisarSynapticsV2(Stream st, byte[] cabecalho, int n, Pe pe, long len)
        {
            string secao;
            byte[] v1 = DesembrulharV2(st, pe, len, out secao);
            if (v1 == null) return null;
            Resultado r = new Resultado();
            r.Familia = "Synaptics-V2";
            r.Tipo = TipoArquivo.Infectado;
            r.RemontarSynapticsV2 = true;
            r.TamanhoOriginal = v1.Length;
            r.Detalhe = "worm V1 cifrado na secao " + secao + " (XOR rand() do MSVC + zlib)";
            return r;
        }

        static void ExtrairSynapticsV2(Stream origem, Stream destino)
        {
            origem.Position = 0;
            byte[] cab = new byte[(int)Math.Min(origem.Length, LeituraInicial)];
            int n = LerTudo(origem, cab, cab.Length);
            Pe pe = LerPe(cab, n, 0);
            string secao;
            byte[] v1 = pe == null ? null : DesembrulharV2(origem, pe, origem.Length, out secao);
            if (v1 == null) throw new InvalidDataException("nao foi possivel decifrar a camada Synaptics V2");
            destino.Write(v1, 0, v1.Length);
        }
    }
}
