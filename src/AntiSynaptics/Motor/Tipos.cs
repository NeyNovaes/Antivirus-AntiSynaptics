// AntiSynaptics - tipos de resultado da analise
namespace AntiSynaptics
{
    // Depois de remover as camadas, o que sobrou e apenas o virus (nao ha programa original).
    public class SoVirusException : System.Exception
    {
        public SoVirusException(System.Collections.Generic.List<string> camadas, Resultado r)
            : base("o arquivo contem apenas virus" + (camadas.Count > 0 ? " (camadas: " + string.Join(" + ", camadas.ToArray()) + " + " + r.Familia + ")" : " (" + r.Familia + ")"))
        {
        }
    }

    public enum TipoArquivo
    {
        Limpo = 0,
        Infectado = 1,          // virus + programa original recuperavel
        Componente = 2,         // arquivo do proprio virus (sem original)
        Ignorado = 3,           // nao e PE / erro de leitura
        BloqueadoAntivirus = 4  // o antivirus impediu a leitura
    }

    public class Resultado
    {
        public TipoArquivo Tipo;
        public string Familia = "";
        public long OffsetOriginal;
        public long TamanhoOriginal;
        public string Detalhe = "";
        // Neshta: o original nao e um trecho continuo; precisa ser remontado (ver Familias/Neshta.cs).
        public bool RemontarNeshta;
        // Synaptics V2: o original e o V1 decifrado e descomprimido da secao .EBSS (ver Familias/SynapticsV2.cs).
        public bool RemontarSynapticsV2;
    }
}
