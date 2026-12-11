// AntiSynaptics - motor de deteccao: classificacao de arquivos e remocao das camadas de virus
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
        const int LeituraInicial = 256 * 1024;

        // Os dois virus se reinfectam mutuamente: ja foram vistos arquivos com mais de 10 camadas.
        public const int MaxCamadas = 64;

        public static Resultado Analisar(Stream st)
        {
            Resultado r = new Resultado();
            long len = st.Length;
            if (len < 1024) { r.Tipo = TipoArquivo.Ignorado; r.Detalhe = "arquivo pequeno demais"; return r; }

            byte[] b = new byte[(int)Math.Min(len, LeituraInicial)];
            st.Position = 0;
            int n = LerTudo(st, b, b.Length);
            Pe p1 = LerPe(b, n, 0);
            if (p1 == null) { r.Tipo = TipoArquivo.Ignorado; r.Detalhe = "nao e um executavel PE"; return r; }

            foreach (Detector detectar in Familias)
            {
                Resultado rf = detectar(st, b, n, p1, len);
                if (rf != null) return rf;
            }
            r.Tipo = TipoArquivo.Limpo;
            return r;
        }

        // Cada familia recebe o arquivo (stream), o inicio ja lido (cabecalho, n bytes),
        // o PE principal e o tamanho total. Devolve null se o arquivo nao for dela.
        delegate Resultado Detector(Stream st, byte[] cabecalho, int n, Pe pe, long tamanho);

        // Familias conhecidas, das deteccoes mais especificas para as mais gerais.
        // Para adicionar uma familia: crie Familias/<Nome>.cs e registre aqui (docs/ARQUITETURA.md).
        static readonly Detector[] Familias = { AnalisarNeshta, AnalisarMofksys, AnalisarSynapticsV2, AnalisarSynaptics, AnalisarNitol };

        static FileStream Abrir(string caminho)
        {
            return new FileStream(caminho, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }

        static bool BloqueioAntivirus(Exception ex)
        {
            int hr = Marshal.GetHRForException(ex) & 0xFFFF;
            return hr == 225 || hr == 226; // ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED
        }

        static Resultado Erro(Exception ex)
        {
            Resultado r = new Resultado();
            if (BloqueioAntivirus(ex))
            {
                r.Tipo = TipoArquivo.BloqueadoAntivirus;
                r.Detalhe = "leitura bloqueada pelo antivirus (provavelmente ja foi para a quarentena)";
            }
            else { r.Tipo = TipoArquivo.Ignorado; r.Detalhe = ex.Message; }
            return r;
        }

        public static Resultado AnalisarArquivo(string caminho)
        {
            try
            {
                using (FileStream fs = Abrir(caminho)) return Analisar(fs);
            }
            catch (Exception ex) { return Erro(ex); }
        }

        public static void Extrair(Stream origem, Resultado r, Stream destino)
        {
            if (r.RemontarNeshta) { ExtrairNeshta(origem, destino); return; }
            if (r.RemontarSynapticsV2) { ExtrairSynapticsV2(origem, destino); return; }
            CopiarTrecho(origem, r.OffsetOriginal, r.TamanhoOriginal, destino);
        }

        static void CopiarTrecho(Stream origem, long offset, long tamanho, Stream destino)
        {
            origem.Position = offset;
            byte[] buf = new byte[1024 * 1024];
            long falta = tamanho;
            while (falta > 0)
            {
                int lidos = origem.Read(buf, 0, (int)Math.Min(buf.Length, falta));
                if (lidos <= 0) throw new IOException("fim de arquivo inesperado ao extrair o original");
                destino.Write(buf, 0, lidos);
                falta -= lidos;
            }
        }

        // Remove todas as camadas de infeccao (de qualquer familia) de 'origem' e grava
        // o resultado em 'destino'. Retorna a lista de familias removidas (vazia = ja limpo).
        // Arquivos ate este tamanho tem as camadas removidas em memoria (uma unica gravacao no disco).
        const long LimiteEmMemoria = 300L * 1024 * 1024;

        public static List<string> Desinfetar(string origem, string destino)
        {
            List<string> camadas = new List<string>();
            long tamanho = new FileInfo(origem).Length;
            if (tamanho <= LimiteEmMemoria)
            {
                byte[] dados;
                using (FileStream fs = Abrir(origem))
                {
                    dados = new byte[tamanho];
                    if (LerTudo(fs, dados, dados.Length) != dados.Length) throw new IOException("leitura incompleta");
                }
                byte[] limpo = DesinfetarBytes(dados, camadas);
                if (camadas.Count == 0) return camadas;
                if (Analisar(new MemoryStream(limpo)).Tipo != TipoArquivo.Limpo)
                    throw new InvalidOperationException("o resultado ainda nao esta limpo");
                File.WriteAllBytes(destino, limpo);
                return camadas;
            }
            string atual = origem;
            string tmpAnterior = null;
            try
            {
                while (camadas.Count < MaxCamadas)
                {
                    Resultado r = AnalisarArquivo(atual);
                    if (r.Tipo == TipoArquivo.Limpo) break;
                    if (r.Tipo == TipoArquivo.Componente)
                        throw new SoVirusException(camadas, r);
                    if (r.Tipo != TipoArquivo.Infectado)
                        throw new InvalidOperationException("camada " + camadas.Count + ": " + r.Detalhe);
                    string prox = destino + ".camada" + camadas.Count;
                    using (FileStream fi = Abrir(atual))
                    using (FileStream fo = new FileStream(prox, FileMode.Create, FileAccess.Write, FileShare.None))
                        Extrair(fi, r, fo);
                    if (tmpAnterior != null) File.Delete(tmpAnterior);
                    tmpAnterior = prox;
                    atual = prox;
                    camadas.Add(r.Familia);
                }
                if (camadas.Count == 0) return camadas;
                Resultado fim = AnalisarArquivo(atual);
                if (fim.Tipo != TipoArquivo.Limpo)
                    throw new InvalidOperationException("o resultado ainda nao esta limpo: " + fim.Detalhe);
                if (File.Exists(destino)) File.Delete(destino);
                File.Move(atual, destino);
                tmpAnterior = null;
                return camadas;
            }
            finally
            {
                if (tmpAnterior != null && File.Exists(tmpAnterior)) File.Delete(tmpAnterior);
            }
        }

        // Remove todas as camadas de virus de um executavel em memoria.
        public static byte[] DesinfetarBytes(byte[] d, List<string> camadas)
        {
            for (int i = 0; i < MaxCamadas; i++)
            {
                Resultado r = Analisar(new MemoryStream(d));
                if (r.Tipo == TipoArquivo.Limpo) return d;
                if (r.Tipo == TipoArquivo.Componente) throw new SoVirusException(camadas, r);
                if (r.Tipo != TipoArquivo.Infectado) throw new InvalidOperationException(r.Detalhe);
                MemoryStream o = new MemoryStream();
                Extrair(new MemoryStream(d), r, o);
                d = o.ToArray();
                camadas.Add(r.Familia);
            }
            throw new InvalidOperationException("mais de " + MaxCamadas + " camadas de virus");
        }
    }
}
