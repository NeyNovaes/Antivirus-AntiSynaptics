# Relatório do incidente — PC de reprogramação automotiva (05/12/2026)

Registro técnico do caso que deu origem às versões 2.0 a 3.1 do AntiSynaptics. Ele cobre o que foi encontrado, como cada ameaça foi identificada e como foi corrigida, sempre preservando as ferramentas automotivas.

## Resumo

| Ameaça | Tipo | Como chegou / se espalhava | Situação final |
|---|---|---|---|
| **Synaptics** (XRed) | Infecta `.exe` e planilhas; captura teclado; envia e-mail; baixa arquivos | Instaladores e ferramentas copiados, pendrives (`autorun.inf`) | Removido; originais recuperados (com camadas de até 23 níveis) |
| **Mofksys** (`TJprojMain`) | Infecta `.exe` (VB6) | Junto com o Synaptics: os dois se infectavam mutuamente | Removido; originais recuperados |
| **Neshta** (2005) | Infecta `.exe`; sequestra a abertura de todos os `.exe` | `C:\Windows\svchost.com`; reativado pelo Edge/WebView2 infectados | Removido; 510 programas recuperados, 281 com a assinatura do fabricante |
| **njRAT** (`Windows.exe`) | Trojan de acesso remoto (tela, câmera, comandos, downloads) | `Temp\paylod.exe` em 04/12, origem não identificada | Removido (3 cópias) |

## Linha do tempo

| Data/hora | Evento |
|---|---|
| 19/09/2026 | Primeiro vestígio do Synaptics (`Temp\._cache_Synaptics.exe`) |
| 04/12 13:23 | njRAT instalado: `Startup\Windows.exe`, `Templates\Windows.exe`, `Temp\paylod.exe` |
| 05/12 13:12 | AntiSynaptics 2.0: Synaptics removido, 106 arquivos restaurados |
| 05/12 13:45 | Triagem: programas sem assinatura "reinfectados"; Windows.exe suspeito |
| 05/12 14:12 | Diagnóstico: Windows.exe = njRAT; terceiro vírus = Neshta |
| 05/12 14:20 | Contenção: associação dos `.exe` corrigida; `svchost.com` e njRAT para a quarentena |
| 05/12 14:41 | AntiSynaptics 3.0: Neshta com chave fixa (só parte dos arquivos) |
| 05/12 15:09 | AntiSynaptics 3.1: chave correta; 510 restaurados, 2 falhas |

## Achados importantes e como foram identificados

### 1. Synaptics guarda o original como recurso `EXERESX`
- **Como foi visto:** análise da árvore de recursos de uma amostra (`AnyDesk.exe`). Os recursos RCDATA `EXERESX`, `EXEVSNX`, `XLSM` e `KBHKS` aparecem com a descrição "Synaptics Pointing Device Driver".
- **Comprovação:** o `EXERESX` é o AnyDesk 9.8.5 intacto, com a assinatura da AnyDesk Software GmbH válida.
- **Outras capacidades encontradas:**
  - captura de teclado (`KBHKS`);
  - envio de e-mail por `smtp.gmail.com` para `xredline*@gmail.com`;
  - download de arquivos do Google Drive e do Dropbox;
  - macro de Excel que libera todas as macros (`VBAWarnings = 1`);
  - `autorun.inf` em pendrives.

### 2. Mofksys cola um stub VB6 na frente do original
- **Como foi visto:** um segundo PE começa logo depois do stub, e no fim do arquivo há um trailer de 25 bytes que começa com um `uint32` igual ao tamanho do original.
- **Assinatura do stub:** `MSVBVM60.DLL` com `TJprojMain` nas informações de versão.

### 3. Synaptics e Mofksys se reinfectam
- **Achado:** na Lixeira havia arquivos com até **23 camadas alternadas**.
- **Correções:**
  - limite de camadas ampliado para 64;
  - camadas removidas em memória (cerca de 10 s por arquivo);
  - arquivos que, depois das camadas, são só vírus vão para a quarentena.

### 4. Falso positivo e bug de cache
- **Falso positivo:** a triagem marcava o próprio `AntiSynaptics.exe` como infectado, porque ele contém os nomes dos recursos como texto. A correção foi exigir o prefixo de tamanho `07 00` dos nomes de recurso do Windows.
- **Bug de cache:** um `._cache_Synaptics.exe` foi restaurado com o nome `Synaptics.exe`. A correção: caches com nome de vírus vão para a quarentena.
- **Driver oficial do touchpad:** o driver em `C:\Program Files\Synaptics\SynTP` fica protegido. A entrada "Synaptics Pointing Device Driver" só é tratada como vírus se o programa de destino não tiver assinatura válida.

### 5. Windows.exe = njRAT
- **Como foi visto:** extração dos textos internos de um .NET de 26 KB.
  - `Stub.exe`;
  - `SGFjS2Vk` (Base64 de "HacKed");
  - textos invertidos: `Software\Microsoft\Windows\CurrentVersion\Run` e **`ecutuning.ddns.net`**, o servidor de comando, que aparecia no cache DNS;
  - `avicap32`, `CopyFromScreen`, `NtSetInformationProcess` (processo crítico) e notificação pelo Discord.
- **Remoção segura:** só finalizar o processo depois de confirmar que ele **não** estava marcado como crítico. Finalizar um processo crítico causa tela azul.

### 6. Neshta: o terceiro vírus que causava a "reinfecção"
- **Como foi visto:** arquivos "restaurados" tinham 41.472 bytes a mais. O início era um PE Delphi de 41.472 bytes com o texto *"Neshta 1.0 Made in Belarus"*.
- **Sequestro dos `.exe`:** `HKLM\SOFTWARE\Classes\exefile\shell\open\command = C:\WINDOWS\svchost.com "%1" %*`. Todo programa aberto passava pelo vírus. A ordem segura é corrigir a associação **antes** de remover o `svchost.com`; ao contrário, nenhum programa abre.
- **Também infecta `C:\Program Files (x86)`:** o Neshta só exclui `PROGRA~1`. Foram atingidos Edge e WebView2 (o que o reativava), Ford IDS, VCX, Autel, Bosch e Visual Studio.

### 7. A chave do Neshta
- **Estrutura do arquivo infectado:** `[corpo 41.472][original a partir de 41.472][primeiros 41.472 bytes do original]`. Desses bytes deslocados, só os 1.000 primeiros são cifrados com XOR.
- **Primeira hipótese:**
  - com texto conhecido (cabeçalho do Synaptics), a chave conferiu em 988 de 988 bytes com `Random(255)` do Delphi e semente 0;
  - funcionou nas primeiras amostras, mas 558 arquivos falharam no PC.
- **Investigação:**
  - um EFILive limpo reinfectado, comparado com o original assinado, deu outra chave;
  - força bruta em 2³² sementes (1 s) encontrou `0x64726F57` ("Word");
  - o corpo do vírus era idêntico nos dois casos, então a semente vinha do próprio programa.
- **Descoberta:** a semente é o **DWORD no byte 1234 do original**, que fica fora da parte cifrada e por isso é legível no arquivo infectado.
- **Confirmação:**
  - **7 de 7 amostras**, com sementes `0`, `0x64726F57`, `0x680002F2` e `0x25FFC08B`;
  - o `CDM21228_Setup.exe` (Neshta + Synaptics + Neshta) voltou com a **assinatura válida da FTDI**.

### 8. Zips incompletos travavam a varredura
- **Causa:** em zips sem o registro final (`PK 05 06`), a biblioteca de zip do .NET Framework varre o arquivo inteiro de trás para frente. Um zip de 2,37 GB levava vários minutos.
- **Correção:** conferir os últimos 64 KB antes de abrir. Zips incompletos aparecem como `ZIP_INCOMPLETO` (139 no PC, de calibrações GM baixadas incompletas).

### 9. Outros achados
- **Defender sabotado:**
  - desativado;
  - `MpCmdRun.exe` com Debugger IFEO apontando para `systray.exe`;
  - `dControl` presente.

  O script `Reativar-Defender` desfaz isso e cria exclusões para as ferramentas automotivas.
- **Google Updater e Telegram Updater sem assinatura:** movidos para a quarentena por hash exato (`Remover-Updaters`).
- **Ferramentas automotivas preservadas:** Bosch/Vetronix, GM MDI, JLR SDD, Ford IDS, Facilitador SPS, Autel, TOPDON, Scanmatik, VCX, PCMFlash, BitBox, EFILive, HP Tuners e FlexiHub (usado).

## Resultado final (AntiSynaptics 3.1)

- **Restaurados:** 510 arquivos, dos quais **281 com a assinatura digital original válida**. Entre os assinantes: Microsoft (108), EFILive, Intel, Oracle, Bosch, TOPDON, FTDI, General Motors e Scanmatik.
- **Somados às execuções anteriores (2.0 a 3.0):** mais de 700 arquivos recuperados sem apagar nenhum programa.
- **Pendências:**
  - 2 instaladores antigos ainda infectados, provavelmente de 16 bits (DAO do Ford IDS e `MAKEDAT.exe` da Cummins);
  - `Downloads\AnyDesk.exe` restaurado sem assinatura (recomendado baixar de novo).

## Indicadores de comprometimento (IOCs)

| Tipo | Valor |
|---|---|
| njRAT SHA-256 | `B107529CCC4A4AD32AB1BD60EF6AE6B1CEBC5E5252C0A6CD53A0CF6028E346D2` |
| njRAT servidor | `ecutuning.ddns.net` (porta provável 11560) |
| njRAT arquivos | `Startup\Windows.exe`, `Templates\Windows.exe`, `Temp\paylod.exe` |
| Neshta SHA-256 (`svchost.com`) | `014A90F463D8B8D95DDB559BD6C18858A45D759E1C5C0EF0A6090ED1BE93668C` |
| Neshta arquivos | `%windir%\svchost.com`, `%windir%\directx.sys`, `%TEMP%\tmp5023.tmp`, `%TEMP%\3582-490\` |
| Neshta registro | `exefile\shell\open\command` = `svchost.com "%1" %*` |
| Synaptics | `C:\ProgramData\Synaptics\Synaptics.exe`, Run "Synaptics Pointing Device Driver", `._cache_*.exe`, `xred.site50.net`, `xredline1/2/3@gmail.com` |
| Mofksys | stub `TJprojMain` / `MSVBVM60.DLL`; `Worm:Win32/Mofksys.RND!MTB` |

## Ferramentas criadas

| Ferramenta | Função |
|---|---|
| `AntiSynaptics.exe` 3.1 | Remove Synaptics, Mofksys e Neshta e recupera os originais (`.exe`, planilhas e `.zip`) |
| `Triagem-Seguranca.ps1` | Triagem somente leitura: processos, inicialização, serviços, drivers, rede, Defender e desempenho |
| `Diagnostico-Arquivos.ps1` | Estrutura interna, recursos e textos de arquivos suspeitos |
| `Conter-Ameacas.ps1` | Contenção do Neshta e do njRAT na ordem segura |
| `Remover-Updaters.ps1` | Quarentena por hash exato |
| `Reativar-Defender.ps1` | Exclusões automotivas e remoção da sabotagem do Defender |
| `Reparar-Windows.ps1` | SFC, DISM e reparo da busca e do menu Iniciar |

## Lições

1. **Restaurar não basta enquanto houver um infector ativo.** É preciso remover a persistência (Neshta) antes, ou junto.
2. **"Limpo" num detector pode ser outra família.** Comparar com o original assinado foi o que revelou o Neshta e a chave variável.
3. **Testes com amostras reais em memória** pegaram os casos difíceis sem gravar vírus em disco.
4. **Assinatura digital válida depois da recuperação** é a prova de que o original voltou idêntico.

---

# Casos atendidos com a versão em Python (26/11 a 27/11/2026)

Antes da unificação (3.4), um outro PC de manutenção foi atendido com a primeira versão da ferramenta, em Python (hoje em [`legado/python/`](../legado/python/)). O que ela tinha e esta não tinha foi incorporado na 3.4.

## Disco D: de um PC de manutenção — Synaptics + Nitol

| Item | Synaptics | Nitol |
|---|---|---|
| Executáveis verificados | 294 | — |
| Infectados | 169 (até 4 camadas, inclusive a variante 2 `.EBSS`) | 82 `lpk.dll` falsos |
| Recuperados | 169 de 169 | — (não há original) |
| Compactados contaminados | — | 5 (`.rar` e `.zip`) |

- **Originais idênticos, por quatro métodos:**
  - comparação com originais limpos do Dropbox (`3DSetup.exe`, `vcredist2008_9.0.30729.exe`, `HomePage.exe`: mesmo SHA-256);
  - 60 assinaturas digitais válidas (Intel, Realtek, Microsoft, TeamViewer, WinRAR…), nenhuma `HashMismatch`;
  - comparação com uma cópia limpa já existente no disco;
  - 161 de 161 hashes esperados, calculados antes da limpeza.
- **Nitol em compactados:** no `.zip` de 174 MB, os outros 1.118 arquivos ficaram com o mesmo CRC; nos 3 `.rar`, só o `lpk.dll` saiu.
- **Pendência encontrada na unificação (11/12):** ainda há um `lpk.dll` do Nitol em `D:\DP_WLAN_15025\Atheros\FORCED\5x86\Intermediate\` (SHA-256 `66975B08…`). A 3.4 o detecta; falta rodar a opção [2].

## `MDI_Transceiver_FC EN.exe` — 12 camadas e nenhum original

Três arquivos de um PC (pasta da área de trabalho de um usuário) foram para a quarentena como "worm puro" e o programa não voltou. A análise, só lendo bytes, mostrou:

```
MDI_Transceiver_FC EN scv.exe (5,6 MB)
 └ Mofksys → Synaptics → Mofksys → Synaptics → Mofksys      ← = ._cache_ de 26/08 (1,96 MB)
                                               └ Synaptics → Mofksys → Synaptics
                                                              └ Mofksys puro (138.448 bytes)
```

- Os três arquivos terminam no **mesmo núcleo**: o Mofksys puro (`5de6c571…`), sem hospedeiro (trailer com tamanho 0).
- Até o `._cache_` de agosto já tinha 5 camadas e nada do programa: o original foi perdido **antes de 26/08/2026**. A ferramenta acertou ao não devolver nada; a saída foi baixar o programa de novo.
- **Formato do trailer do Mofksys** confirmado nas 7 camadas VB6: `[uint32 tamanho do hospedeiro][21 bytes que começam com 10 0E e terminam com B2 8F ..]`.
- **Persistência observada ao vivo** na máquina: `Windows\Resources\Themes\explorer.exe` e `Windows\Resources\svchost.exe` se vigiando (exclusão com "Acesso negado"), política que desliga o Defender, `Start = 4` em `WinDefend`/`SecurityHealthService`/`wscsvc`, e o `DXPSvc` da Bosch reabrindo o `DXP.exe` infectado. Isso deu origem à fase 0 (contenção) da 3.4.

---

# Fraude bancária por acesso remoto (11/12/2026) — origem da versão 3.5

Num PC do financeiro, transferências não autorizadas começaram logo depois do login no banco. O único programa suspeito conhecido era o `birdid-sign-plugin.exe`, que rodava em segundo plano.

## O que foi descartado

- **`birdid-sign-plugin.exe`: legítimo.** Assinado pela Soluti (EV, GlobalSign) em 22/07/2025, conteúdo íntegro. Programa em Go do projeto `VaultID/vault-sign-plugin`, só com funções de certificado digital, conexões só para a Soluti e um servidor local. O "inválido" no Windows vem de o certificado ter vencido em 16/09/2025 sem carimbo de tempo.
- **AnyDesk:** o histórico completo (`connection_trace.txt`) só tinha 3 acessos de entrada, em setembro de 2025.

## O responsável

A investigação (`Investigar-Fraude-Bancaria.ps1`) apontou um agente de acesso remoto sem assinatura, disfarçado de software corporativo:

| Item | Valor |
|---|---|
| Programa | "Infra-Sync Enterprise Agent" / "Infra-Sync Enterprise IT" |
| Executável | `C:\ProgramData\InfraSync\bin\infra-sync-agent.exe -connect-daemon` (SHA-256 `8F85F571…F8F03`) |
| Instalador | `%TEMP%\IS-Setup-1.0.46-7015.exe`, de 19/11/2026 09:31 (SHA-256 `A86C72C1…9EB72`) |
| Persistência | Tarefas "InfraSync Agent Maintenance" e "InfraSync Agent Recovery" (reinstala com `-allow-unsigned`) |
| Servidor | `142.93.132.27:9500`, conectado durante a varredura |
| Entrada provável | `Downloads\xls-arq-convertido-v92818-1231.hta` |

O agente tinha se regravado minutos antes da varredura, o que mostra que estava ativo. Com ele, o golpista controla o PC e usa a sessão do banco já aberta.

## Achados à parte

- Ativador pirata **AAct** (`C:\Windows\AAct_Tools`, `SppExtComObjHook.dll`, `SppExtComObjPatcher.exe`) com exclusões no Defender. Não causou o golpe, mas enfraquecia a proteção.

## Correções que o caso gerou

- AntiSynaptics 3.5: remoção do agente (tarefas → processo → arquivos → "Programas e Recursos" → firewall), quarentena de `.hta` de phishing e opção [5] de investigação.
- Script de investigação: leitura do `connection_trace.txt` do AnyDesk (UTF-16 sem BOM), separação do ID do próprio PC e `.hta` em Downloads como risco ALTO.

---

# PC de assistência técnica com suporte remoto (11/12/2026)

AntiSynaptics 3.5 (opção [2]) e investigação de fraude (opção [5]) rodados a distância, pelo suporte remoto, a partir da cópia protegida na pasta compartilhada.

## Resultado

- **Nitol:** dois `lpk.dll` falsos em backups de alinhadores 3D, dentro de uma pasta de arquivos compartilhados. Removidos. O PC já tinha tido Synaptics (limpo antes com a versão em Python, pelo histórico do PowerShell).
- **Fraude bancária:** nada encontrado. AnyDesk e TeamViewer instalados e usados para suporte; última conexão de entrada pelo AnyDesk em 22/08/2025 e pelo TeamViewer em 14 e 15/09/2026. Nenhuma extensão de navegador fora da loja, `hosts` limpo, nenhum proxy.
- **Antivírus:** Avast Free ativo (por isso o Defender desligado) e Malwarebytes instalado.

## Correções que o caso gerou

- **Quarentena com caminhos longos:** os dois `lpk.dll` saíram como "APAGADO" porque, dentro da quarentena, o caminho passava de 300 caracteres. Corrigido (nome curto + índice).
- **Falsos alarmes da investigação:** Defender desligado com outro antivírus ativo, proxy do WinHTTP, drivers `\SystemRoot`, atalho de MSI, AnyDesk de 0 bytes e `.js` de projetos em subpastas de Downloads.
- **Alpemix** (ferramenta turca de acesso remoto, usada aqui pelo próprio técnico) entrou na lista de ferramentas reconhecidas, junto com Getscreen, RemotePC, Tactical RMM e a Assistência Rápida do Windows.
