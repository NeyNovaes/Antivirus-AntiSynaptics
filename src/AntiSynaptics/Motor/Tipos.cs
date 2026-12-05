// AntiSynaptics - tipos de resultado da analise
namespace AntiSynaptics
{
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
    }
}
