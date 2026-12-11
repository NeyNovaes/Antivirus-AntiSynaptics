// AntiSynaptics - relatorio, log e saida no console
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
    class ItemRelatorio
    {
        public string Fase, Caminho, Status, Detalhe;
    }

    partial class Program
    {
        static void Finalizar()
        {
            string csv = Path.Combine(PastaRelatorio, "relatorio.csv");
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Fase;Caminho;Status;Detalhe");
            foreach (ItemRelatorio it in Relatorio)
                sb.AppendLine(Csv(it.Fase) + ";" + Csv(it.Caminho) + ";" + Csv(it.Status) + ";" + Csv(it.Detalhe));
            File.WriteAllText(csv, sb.ToString(), new UTF8Encoding(true));

            Log("------------------------------------------------------------", ConsoleColor.Cyan);
            if (Relatorio.Count == 0)
                Log(Caminhos.Count > 0
                    ? "Nenhum sinal de Synaptics, Mofksys, Neshta ou Nitol nos itens verificados (so a pasta/arquivo escolhido, nao o PC inteiro)."
                    : "Nenhum sinal de Synaptics, Mofksys, Neshta ou Nitol encontrado. Computador limpo destes virus.", ConsoleColor.Green);
            else
            {
                foreach (var g in Relatorio.GroupBy(x => x.Fase + " / " + x.Status))
                    Log(string.Format("  {0,-45} {1}", g.Key, g.Count()));
                if (!Limpar)
                    Log("Rode novamente e escolha a opcao [2] para LIMPAR.", ConsoleColor.Yellow);
                else if (Relatorio.Any(x => x.Status.EndsWith("NO_REINICIO")))
                    Log("Alguns arquivos so serao corrigidos no proximo reinicio. REINICIE e rode a verificacao de novo.", ConsoleColor.Yellow);
                else
                    Log("Limpeza concluida. Recomendado: rodar a verificacao [1] mais uma vez.", ConsoleColor.Green);
                if (Limpar && Relatorio.Any(x => x.Status == "RESTAURADO"))
                    Log("Obs.: RESTAURADO = o virus conhecido foi removido. Isso NAO certifica que o programa em si (crack, keygen, " +
                        "instalador sem assinatura) seja confiavel; prefira versoes oficiais.", ConsoleColor.DarkYellow);
            }
            if (FraudeBancariaDetectada)
            {
                Log("!!! ACESSO REMOTO DE FRAUDE BANCARIA ENCONTRADO NESTE PC !!!", ConsoleColor.Red);
                Log("  1. Avise o banco agora (bloqueio do internet banking, contestacao de transferencias).", ConsoleColor.Red);
                Log("  2. De OUTRO aparelho: troque senhas do banco, e-mail e certificado digital; revogue o certificado.", ConsoleColor.Red);
                Log("  3. Guarde a pasta da quarentena e este relatorio: sao prova para o banco e o boletim de ocorrencia.", ConsoleColor.Red);
                Log("  4. Rode a opcao [5] (investigacao de fraude) e verifique os outros PCs. O mais seguro e formatar.", ConsoleColor.Red);
            }
            Log("Relatorio: " + csv, ConsoleColor.Cyan);
            if (Limpar) Log("Copias dos infectados (inertes, .vir): " + PastaQuarentena, ConsoleColor.Cyan);
        }

        static string Csv(string s)
        {
            s = s ?? "";
            return "\"" + s.Replace("\"", "\"\"") + "\"";
        }

        static void Add(string fase, string caminho, string status, string detalhe)
        {
            ItemRelatorio it = new ItemRelatorio();
            it.Fase = fase; it.Caminho = caminho; it.Status = status; it.Detalhe = detalhe;
            Relatorio.Add(it);
        }

        static void Log(string msg) { Log(msg, ConsoleColor.Gray); }

        static void Log(string msg, ConsoleColor cor)
        {
            string linha = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            Cor(cor, linha);
            try { File.AppendAllText(LogArq, linha + Environment.NewLine, Encoding.UTF8); } catch { }
        }

        static void Cor(ConsoleColor c, string msg)
        {
            ConsoleColor ant = Console.ForegroundColor;
            Console.ForegroundColor = c;
            Console.WriteLine(msg);
            Console.ForegroundColor = ant;
        }

        static void Progresso(int i, int total)
        {
            try { Console.Write("\r    " + i + " de " + total + " (" + (i * 100 / Math.Max(1, total)) + "%)   "); } catch { }
        }

        static void LimparLinha()
        {
            try { Console.Write("\r" + new string(' ', Math.Max(1, Console.WindowWidth - 1)) + "\r"); } catch { }
        }
    }
}
