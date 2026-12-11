// AntiSynaptics - ponto de entrada, argumentos, menu e fluxo principal
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using System.Collections.Generic;
using System.Management;
using System.Reflection;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AntiSynaptics
{
    partial class Program
    {
        // Lida do AssemblyInfo.cs (fonte unica): "3.5" para a versao 3.5.0.0
        static readonly string Versao = Assembly.GetExecutingAssembly().GetName().Version.ToString(2);
        static bool Limpar, RecuperarDefender, IncluirRede, SemPausa;
        static List<string> Caminhos = new List<string>();
        static string Base = Path.Combine(Environment.GetEnvironmentVariable("SystemDrive") + "\\", "AntiSynaptics");
        static string PastaRelatorio, PastaQuarentena, LogArq, Carimbo;
        static string Windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        static string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        static List<ItemRelatorio> Relatorio = new List<ItemRelatorio>();
        static Dictionary<string, string> CacheClass = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> ExtExe = new HashSet<string> { ".exe", ".scr" };
        static readonly HashSet<string> ExtPlanilha = new HashSet<string> { ".xlsm", ".xlsx", ".xltm", ".xls" };
        // Nomes que o Defender da as familias tratadas (opcao [3]). O Defender chama o Synaptics de
        // "Asruex" e "Floxif" em algumas maquinas: nos PCs atendidos, arquivos com esses nomes eram
        // Synaptics e voltaram com a assinatura original. So sao recuperados os que tiverem uma
        // familia conhecida por dentro; o resto continua na quarentena do Defender.
        static readonly string[] NomesAmeacasDefender = { "Mofksys", "Synaptics", "XRed", "Zegost", "Delf", "Neshta", "AutoRun", "Nitol", "Asruex", "Floxif" };

        // Pastas onde o Synaptics se instala (tudo dentro delas e do virus).
        static string[] PastasSynaptics
        {
            get
            {
                return new[] {
                    Path.Combine(ProgramData, "Synaptics"),
                    Path.Combine(Windir, "System32", "Synaptics"),
                    Path.Combine(Windir, "SysWOW64", "Synaptics")
                };
            }
        }

        static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            try { Console.Title = "AntiSynaptics " + Versao; } catch { }
            bool modoEscolhido = false, semElevar = false;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant().TrimStart('-', '/');
                if (a == "verificar") { modoEscolhido = true; }
                else if (a == "limpar") { Limpar = true; modoEscolhido = true; }
                else if (a == "defender") { RecuperarDefender = true; }
                else if (a == "rede") { IncluirRede = true; }
                else if (a == "sem-pausa") { SemPausa = true; }
                else if (a == "sem-elevar") { semElevar = true; }
                else if (a == "caminho" && i + 1 < args.Length) { Caminhos.Add(args[++i]); }
                else if (a == "saida" && i + 1 < args.Length) { Base = args[++i]; }
                else if (a == "?" || a == "h" || a == "ajuda") { MostrarAjuda(); return 0; }
                // Pasta ou arquivo arrastado sobre o icone do AntiSynaptics.exe
                else if (Directory.Exists(args[i]) || File.Exists(args[i])) { Caminhos.Add(Path.GetFullPath(args[i])); }
            }
            if (RecuperarDefender) { Limpar = true; modoEscolhido = true; }

            Cabecalho();
            if (!AutoVerificacao()) { Pausa(); return 2; }

            if (!EhAdmin() && !semElevar)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,
                        string.Join(" ", args.Select(x => "\"" + x + "\"").ToArray()));
                    psi.Verb = "runas";
                    psi.UseShellExecute = true;
                    Process.Start(psi);
                    return 0;
                }
                catch
                {
                    Cor(ConsoleColor.Yellow, "Sem permissao de administrador: apenas verificacao parcial sera possivel.");
                    if (Limpar) { Pausa(); return 1; }
                }
            }

            if (!modoEscolhido && Caminhos.Count == 0)
            {
                Console.WriteLine();
                Console.WriteLine("  [1] Verificar o PC inteiro (nao altera nada)");
                Console.WriteLine("  [2] Verificar e LIMPAR o PC inteiro (recupera os programas e planilhas originais)");
                Console.WriteLine("  [3] Verificar, LIMPAR e recuperar arquivos da quarentena do Windows Defender");
                Console.WriteLine("  [4] Verificar/limpar SOMENTE uma pasta ou arquivo");
                Console.WriteLine("  [5] Investigar FRAUDE BANCARIA / roubo de dados (somente leitura)");
                Console.WriteLine("  [0] Sair");
                Console.Write("\n  Escolha: ");
                string op = (Console.ReadLine() ?? "").Trim();
                if (op == "1") { }
                else if (op == "2") Limpar = true;
                else if (op == "3") { Limpar = true; RecuperarDefender = true; }
                else if (op == "5") { InvestigarFraude(); Pausa(); return 0; }
                else if (op == "4")
                {
                    string p = PedirPasta();
                    if (p == null) return 0;
                    Caminhos.Add(p);
                }
                else return 0;
            }
            // Modo pasta (arrastada no icone ou escolhida na opcao 4): perguntar se verifica ou limpa
            if (Caminhos.Count > 0 && !modoEscolhido)
            {
                Console.WriteLine();
                foreach (string c in Caminhos) Cor(ConsoleColor.Cyan, "  Somente: " + c);
                Console.WriteLine("  [1] Verificar (nao altera nada)");
                Console.WriteLine("  [2] Verificar e LIMPAR (recupera os programas e planilhas originais)");
                Console.WriteLine("  [0] Sair");
                Console.Write("\n  Escolha: ");
                string op = (Console.ReadLine() ?? "").Trim();
                if (op == "2") Limpar = true;
                else if (op != "1") return 0;
            }

            try { Executar(); }
            catch (Exception ex) { Cor(ConsoleColor.Red, "ERRO: " + ex); }
            Pausa();
            return 0;
        }

        static void Executar()
        {
            Carimbo = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            PastaRelatorio = Path.Combine(Base, "Relatorios", Environment.MachineName + "_" + Carimbo);
            PastaQuarentena = Path.Combine(Base, "Quarentena", Carimbo);
            Directory.CreateDirectory(PastaRelatorio);
            if (Limpar) Directory.CreateDirectory(PastaQuarentena);
            LogArq = Path.Combine(PastaRelatorio, "log.txt");

            Log("AntiSynaptics " + Versao + " - " + Environment.MachineName + " - modo: " +
                (Limpar ? "LIMPEZA" : "SOMENTE VERIFICACAO (nada sera alterado)"), ConsoleColor.Cyan);
            try { Log("SHA-256 do AntiSynaptics.exe usado: " + Motor.Sha256(Assembly.GetExecutingAssembly().Location)); } catch { }

            if (Caminhos.Count > 0)
            {
                // Somente as pastas/arquivos escolhidos: sem as etapas do PC inteiro
                Log("Modo pasta: somente " + string.Join(" | ", Caminhos.ToArray()), ConsoleColor.Cyan);
                FaseArquivos();
                Finalizar();
                return;
            }
            // Contencao: servicos que reabrem programas infectados ficam parados durante a limpeza
            // e o watchdog do Mofksys e desarmado antes de qualquer processo ser finalizado.
            Log("0/5 Contencao (servicos que reabrem virus, watchdog do Mofksys)...", ConsoleColor.Cyan);
            PausarServicosQueReabrem();
            try
            {
                ContencaoMofksys();
                ContencaoAgentesRemotos();   // acesso remoto de fraude bancaria (ex.: InfraSync)
                FaseProcessos();
                HashSet<string> componentes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                FasePersistencia(componentes);
                FaseComponentes(componentes);
                FaseArquivos();
                if (RecuperarDefender) FaseDefender();
                else Log("5/5 Recuperacao da quarentena do Defender: nao solicitada.", ConsoleColor.Cyan);
            }
            finally { ReligarServicos(); }   // religa mesmo se a varredura for interrompida
            Finalizar();
        }

        // Pede uma pasta (o usuario pode arrastar a pasta para a janela: o caminho e colado).
        static string PedirPasta()
        {
            // Arrastar para dentro da janela NAO funciona: ela roda como administrador e o Windows
            // bloqueia arrastar e soltar do Explorador (nao elevado) para programas elevados (UIPI).
            while (true)
            {
                Console.WriteLine("\n  Cole o caminho da pasta ou arquivo e tecle ENTER,");
                Console.Write("  ou tecle ENTER sem digitar nada para escolher a pasta numa janela: ");
                string p = (Console.ReadLine() ?? "").Trim().Trim('"').Trim();
                if (p.Length == 0)
                {
                    p = EscolherPastaNaJanela();
                    if (p == null) return null;
                }
                if (Directory.Exists(p) || File.Exists(p)) return Path.GetFullPath(p);
                Cor(ConsoleColor.Red, "  Nao encontrado: " + p);
            }
        }

        // Janela "Procurar pasta" do Windows (precisa de uma thread STA).
        static string EscolherPastaNaJanela()
        {
            string escolhida = null;
            System.Threading.Thread t = new System.Threading.Thread(() =>
            {
                using (System.Windows.Forms.FolderBrowserDialog d = new System.Windows.Forms.FolderBrowserDialog())
                {
                    d.Description = "AntiSynaptics - escolha a pasta para verificar/limpar";
                    d.ShowNewFolderButton = false;
                    if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) escolhida = d.SelectedPath;
                }
            });
            t.SetApartmentState(System.Threading.ApartmentState.STA);
            t.Start();
            t.Join();
            return escolhida;
        }

        static void Pausa()
        {
            if (SemPausa) return;
            Console.WriteLine();
            Console.Write("Pressione ENTER para fechar...");
            try { Console.ReadLine(); } catch { }
        }

        static void Cabecalho()
        {
            Cor(ConsoleColor.Cyan, "==============================================================");
            Cor(ConsoleColor.Cyan, "  AntiSynaptics " + Versao + " - remove Synaptics, Mofksys, Neshta, Nitol e agentes de fraude");
            Cor(ConsoleColor.Cyan, "  e recupera os programas e planilhas originais");
            Cor(ConsoleColor.Cyan, "==============================================================");
        }

        static void MostrarAjuda()
        {
            Console.WriteLine("AntiSynaptics.exe [/verificar | /limpar] [/defender] [/rede] [/caminho X ...] [/saida X] [/sem-pausa]");
            Console.WriteLine("  Sem argumentos: abre o menu.");
            Console.WriteLine("  /verificar  so verifica e gera relatorio");
            Console.WriteLine("  /limpar     verifica e limpa");
            Console.WriteLine("  /defender   tambem recupera arquivos da quarentena do Windows Defender");
            Console.WriteLine("  /rede       inclui unidades de rede mapeadas");
            Console.WriteLine("  /caminho X  varre so a pasta X (pode repetir)");
            Console.WriteLine("  /saida X    pasta de relatorios/quarentena (padrao C:\\AntiSynaptics)");
        }
    }
}
