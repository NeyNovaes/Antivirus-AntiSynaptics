// AntiSynaptics - verificacao de assinatura digital (Authenticode) via WinVerifyTrust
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
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO
        {
            public int cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public int cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public int dwUIChoice;
            public int fdwRevocationChecks;
            public int dwUnionChoice;
            public IntPtr pFile;
            public int dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public int dwProvFlags;
            public int dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

        // Retorna o nome do assinante se a assinatura for valida; null caso contrario.
        public static string AssinaturaValida(string caminho)
        {
            Guid acao = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO();
            fi.cbStruct = Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            fi.pcwszFilePath = caminho;
            IntPtr pFi = Marshal.AllocHGlobal(fi.cbStruct);
            try
            {
                Marshal.StructureToPtr(fi, pFi, false);
                WINTRUST_DATA wd = new WINTRUST_DATA();
                wd.cbStruct = Marshal.SizeOf(typeof(WINTRUST_DATA));
                wd.dwUIChoice = 2;           // WTD_UI_NONE
                wd.fdwRevocationChecks = 0;  // WTD_REVOKE_NONE
                wd.dwUnionChoice = 1;        // WTD_CHOICE_FILE
                wd.pFile = pFi;
                wd.dwStateAction = 1;        // VERIFY
                wd.dwProvFlags = 0x1000;     // WTD_CACHE_ONLY_URL_RETRIEVAL (sem rede)
                int rc = WinVerifyTrust(IntPtr.Zero, ref acao, ref wd);
                wd.dwStateAction = 2;        // CLOSE
                WinVerifyTrust(IntPtr.Zero, ref acao, ref wd);
                if (rc != 0) return null;
                try
                {
                    X509Certificate2 c2 = new X509Certificate2(X509Certificate.CreateFromSignedFile(caminho));
                    return c2.GetNameInfo(X509NameType.SimpleName, false);
                }
                catch { return "assinatura valida"; }
            }
            catch { return null; }
            finally
            {
                Marshal.DestroyStructure(pFi, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(pFi);
            }
        }
    }
}
