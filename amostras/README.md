# Amostras para os testes

Esta pasta guarda as amostras reais usadas por `testar.cmd`. **Ela nunca é enviada ao repositório**: o `.gitignore` bloqueia tudo aqui, exceto este README.

As amostras são lidas **de dentro do `.zip` e só em memória**. Nenhum arquivo infectado é extraído para o disco. Não extraia os zips manualmente.

| Arquivo esperado | Conteúdo | SHA-256 do `AnyDesk.exe` dentro do zip |
|---|---|---|
| `mofksys_anydesk.zip` | AnyDesk 9.8.5 infectado pelo Mofksys | `fd675d92814acc5c7baf9399a23b1768987e5e2f835a7b6d283d8e8d9d78c459` |
| `neshta_amostras.zip` | `svchost.com.vir` (corpo do Neshta) e `EFILive_XCal.exe`, `xBusTRTool.exe` e `unins000.exe` infectados por Neshta + Synaptics | `EFILive_XCal.exe` recuperado: `45f9158d21134b8e6d048d5a7047878cf87d22c1d8e6a198be877eac9fc6d7fd` (assinado pela EFILive Limited) |
| `neshta_amostras2.zip` | `EFILive_XCal.exe` limpo reinfectado pelo Neshta (semente "Word"), `dps.exe` (GM DPS), `MDI_Transceiver_FC 20230303.exe` (3 camadas de Neshta) e `CDM21228_Setup.exe` (Neshta + Synaptics + Neshta; recuperado com a assinatura da FTDI) | — |
| `synaptics_anydesk.zip` | AnyDesk 9.8.5 infectado pelo Synaptics | `0d031fa3f0b9ae991f460b4d45a9600dd378d5cfb16bedb75d73caee978bf7b7` |

O original recuperado das duas amostras deve ter o SHA-256 `b25c0cbf0bf56431a3f1df99b7bc3bea4434533a7b4a93a93a51cce6c2955790` (AnyDesk 9.8.5 assinado pela AnyDesk Software GmbH).

Sem as amostras, `testar.cmd` executa apenas os testes com arquivos limpos do Windows.
