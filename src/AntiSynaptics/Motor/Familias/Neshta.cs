// AntiSynaptics - familia Neshta (Virus:Win32/Neshta, 2005): sobrescreve o inicio do programa
using System;
using System.IO;
using System.Text;

namespace AntiSynaptics
{
    public static partial class Motor
    {
        // Estrutura de um arquivo infectado (tamanho = original + 41.472):
        //   [0 .. 41.472)            corpo do virus (programa Delphi de 41.472 bytes)
        //   [41.472 .. fim-41.472)   original a partir do byte 41.472, no lugar
        //   [fim-41.472 .. fim)      os 41.472 primeiros bytes do original, deslocados;
        //                            so os 1.000 primeiros estao cifrados (XOR).
        // Chave: sequencia de Random(255) do Delphi (RandSeed = RandSeed * 134775813 + 1).
        // A semente e o DWORD no byte 1234 do proprio original (fora da parte cifrada, logo
        // legivel no arquivo infectado). Confirmado em 7 amostras reais com sementes diferentes
        // (0, 0x64726F57, 0x680002F2, 0x25FFC08B): cabecalho decifrado valido em todas.
        // O virus tambem se instala como %windir%\svchost.com e muda a associacao dos .exe
        // para que todo programa aberto passe por ele (tratado em Fases/2-Persistencia.cs).
        public const int TamanhoNeshta = 41472;
        const int BytesCifradosNeshta = 1000;
        const int PosicaoSementeNeshta = 1234;
        static readonly byte[] MarcaNeshta = Encoding.ASCII.GetBytes("Neshta");

        // Decifra no lugar os 1.000 primeiros bytes do inicio deslocado (41.472 bytes).
        static void DecifrarInicioNeshta(byte[] inicio)
        {
            uint semente = BitConverter.ToUInt32(inicio, PosicaoSementeNeshta);
            for (int i = 0; i < BytesCifradosNeshta; i++)
            {
                semente = unchecked(semente * 134775813u + 1u);         // Random do Delphi
                inicio[i] ^= (byte)(((ulong)semente * 255UL) >> 32);   // Random(255)
            }
        }

        // Identificacao: PE cujas secoes terminam em 41.472 bytes e com a marca "Neshta" no corpo.
        static Resultado AnalisarNeshta(Stream st, byte[] cabecalho, int n, Pe pe, long len)
        {
            if (pe.FimSecoes != TamanhoNeshta) return null;
            if (IndexOf(cabecalho, Math.Min(n, TamanhoNeshta), MarcaNeshta, 0) < 0) return null;

            Resultado r = new Resultado();
            r.Familia = "Neshta";
            if (len < 2L * TamanhoNeshta)
            {
                r.Tipo = TipoArquivo.Componente;
                r.Detalhe = "corpo do virus Neshta (ex.: svchost.com), sem programa original";
                return r;
            }
            // Confere se o inicio deslocado, decifrado, e um cabecalho PE valido
            byte[] inicio = new byte[TamanhoNeshta];
            st.Position = len - TamanhoNeshta;
            LerTudo(st, inicio, TamanhoNeshta);
            DecifrarInicioNeshta(inicio);
            r.Tipo = TipoArquivo.Infectado;
            r.RemontarNeshta = true;
            r.OffsetOriginal = 0;
            r.TamanhoOriginal = len - TamanhoNeshta;
            r.Detalhe = LerPe(inicio, inicio.Length, 0) != null
                ? "original remontado (inicio deslocado e decifrado)"
                : "ATENCAO: o inicio decifrado nao e um executavel valido";
            return r;
        }

        // Remonta o original: inicio deslocado (decifrado) + restante que ficou no lugar.
        static void ExtrairNeshta(Stream origem, Stream destino)
        {
            long len = origem.Length;
            byte[] inicio = new byte[TamanhoNeshta];
            origem.Position = len - TamanhoNeshta;
            if (LerTudo(origem, inicio, TamanhoNeshta) != TamanhoNeshta) throw new IOException("arquivo Neshta incompleto");
            DecifrarInicioNeshta(inicio);
            destino.Write(inicio, 0, TamanhoNeshta);
            CopiarTrecho(origem, TamanhoNeshta, len - 2L * TamanhoNeshta, destino);
        }
    }
}
