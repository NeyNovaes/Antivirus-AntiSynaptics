// AntiSynaptics - fase 1: processos em execucao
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
        // 1. Processos ------------------------------------------------------
        static void FaseProcessos()
        {
            Log("1/5 Verificando processos em execucao...", ConsoleColor.Cyan);
            int eu = Process.GetCurrentProcess().Id;
            foreach (Process pr in Process.GetProcesses())
            {
                if (pr.Id == eu || pr.Id <= 4) continue;
                string exe = CaminhoProcesso(pr.Id);
                string cl = Classificar(exe);
                if (cl == null) continue;
                string st = "DETECTADO";
                if (Limpar)
                {
                    try { pr.Kill(); pr.WaitForExit(5000); st = "FINALIZADO"; }
                    catch (Exception ex) { st = "FALHA: " + ex.Message; }
                }
                Log("  Processo " + pr.Id + " " + exe + " [" + cl + "] -> " + st, ConsoleColor.Yellow);
                Add("Processo", exe, st, "PID " + pr.Id + "; " + cl);
            }
        }
    }
}
