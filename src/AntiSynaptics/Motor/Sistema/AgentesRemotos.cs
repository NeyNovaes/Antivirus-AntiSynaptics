// AntiSynaptics - agentes de acesso remoto usados em fraude bancaria (RAT), por indicadores
using System;
using System.IO;
using System.Text.RegularExpressions;

namespace AntiSynaptics
{
    // Um agente de acesso remoto malicioso e reconhecido pelos indicadores da campanha (IOCs):
    // nomes, pasta, tarefas, parametros de linha de comando, hashes e servidor de comando.
    // Diferente das familias de virus (Motor/Familias), aqui nao ha programa original para
    // recuperar: tudo do agente vai para a quarentena.
    public class AgenteRemoto
    {
        public string Nome;
        public string[] PastasProgramData = new string[0];   // pastas em %ProgramData% que sao so do agente
        public Regex Executavel;                              // nome do executavel do agente
        public Regex Instalador;                              // nome do instalador (Temp/Downloads)
        public Regex Tarefa;                                  // nome da tarefa agendada
        public Regex Comando;                                 // parametros caracteristicos (sobrevivem a renomeacao)
        public Regex Desinstalacao;                           // DisplayName/Publisher em "Programas e Recursos"
        public string[] Sha256 = new string[0];
        public string[] Servidores = new string[0];           // IPs do servidor de comando (bloqueados no firewall)
    }

    public static partial class Motor
    {
        const RegexOptions Ri = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        public static readonly AgenteRemoto[] AgentesRemotos = {
            // "Infra-Sync Enterprise Agent": RAT disfarcado de agente corporativo de TI. Visto em
            // 12/2026 num PC usado para acessar o banco, logo antes de transferencias nao autorizadas.
            // Instalado em 19/11/2026 a partir de %TEMP%\IS-Setup-<versao>-<id>.exe, provavelmente
            // por um anexo .hta ("xls-arq-convertido-....hta"). Conecta em 142.93.132.27:9500.
            new AgenteRemoto {
                Nome = "InfraSync (acesso remoto usado em fraude bancaria)",
                PastasProgramData = new[] { "InfraSync" },
                Executavel = new Regex(@"^infra-?sync-agent\.exe$", Ri),
                Instalador = new Regex(@"^IS-Setup-[\d.]+-\d+\.exe$", Ri),
                Tarefa = new Regex(@"^InfraSync Agent", Ri),
                Comando = new Regex(@"-connect-daemon|-verify-agent\b.*-allow-unsigned|\\InfraSync\\bin\\", Ri),
                Desinstalacao = new Regex(@"^Infra-?Sync", Ri),
                Sha256 = new[] {
                    "8F85F57190CCE1DB7423AB4761F727F7B7F51268A60895E38B03177E9FFD8F03",   // infra-sync-agent.exe
                    "A86C72C148A8F3D30103D02C85F0CDF93AD2C62121C8F58F1BC0B9A539C9EB72"    // IS-Setup-1.0.46-7015.exe
                },
                Servidores = new[] { "142.93.132.27" }
            }
        };

        // Agente pelo caminho do arquivo (nome do executavel/instalador ou pasta exclusiva).
        public static AgenteRemoto AgentePorCaminho(string caminho, string programData)
        {
            if (string.IsNullOrEmpty(caminho)) return null;
            string nome = Path.GetFileName(caminho);
            foreach (AgenteRemoto a in AgentesRemotos)
            {
                if (a.Executavel != null && a.Executavel.IsMatch(nome)) return a;
                if (a.Instalador != null && a.Instalador.IsMatch(nome)) return a;
                if (!string.IsNullOrEmpty(programData))
                    foreach (string p in a.PastasProgramData)
                    {
                        string pasta = Path.Combine(programData, p).TrimEnd('\\') + "\\";
                        if (caminho.StartsWith(pasta, StringComparison.OrdinalIgnoreCase)) return a;
                    }
            }
            return null;
        }

        // Agente pela linha de comando (tarefa agendada, servico, processo).
        public static AgenteRemoto AgentePorComando(string comando)
        {
            if (string.IsNullOrEmpty(comando)) return null;
            foreach (AgenteRemoto a in AgentesRemotos)
                if (a.Comando != null && a.Comando.IsMatch(comando)) return a;
            return null;
        }

        public static AgenteRemoto AgentePorHash(string sha256)
        {
            if (string.IsNullOrEmpty(sha256)) return null;
            foreach (AgenteRemoto a in AgentesRemotos)
                foreach (string h in a.Sha256)
                    if (h.Equals(sha256, StringComparison.OrdinalIgnoreCase)) return a;
            return null;
        }

        public static AgenteRemoto AgentePorTarefa(string nomeTarefa)
        {
            if (string.IsNullOrEmpty(nomeTarefa)) return null;
            foreach (AgenteRemoto a in AgentesRemotos)
                if (a.Tarefa != null && a.Tarefa.IsMatch(nomeTarefa)) return a;
            return null;
        }

        public static AgenteRemoto AgentePorDesinstalacao(string nomeExibicao, string editor)
        {
            foreach (AgenteRemoto a in AgentesRemotos)
                if (a.Desinstalacao != null && (a.Desinstalacao.IsMatch(nomeExibicao ?? "") || a.Desinstalacao.IsMatch(editor ?? ""))) return a;
            return null;
        }

        // Script .hta nas pastas do usuario: anexo de phishing tipico (ex.: "xls-arq-convertido-....hta").
        // Nenhum programa legitimo deixa .hta em Downloads, Area de Trabalho, AppData ou Temp.
        public static bool HtaDePhishing(string caminho)
        {
            if (string.IsNullOrEmpty(caminho) || !caminho.EndsWith(".hta", StringComparison.OrdinalIgnoreCase)) return false;
            return Regex.IsMatch(caminho, @"\\Users\\[^\\]+\\(Downloads|Desktop|AppData|OneDrive[^\\]*\\(Desktop|Documentos|Documents)|Documents|Documentos)\\", Ri);
        }
    }
}
