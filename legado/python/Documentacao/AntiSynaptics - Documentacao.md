# AntiSynaptics — Análise dos vírus Synaptics e Nitol e guia da ferramenta

27/11/2026 · Oliveira

## Resumo

Os PCs de manutenção estão com dois vírus diferentes, e a ferramenta AntiSynaptics remove os dois e recupera os programas originais. No disco D: analisado, ela restaurou 169 de 169 executáveis infectados, sem nenhuma falha, e encontrou 82 `lpk.dll` falsos e 5 arquivos compactados contaminados.

| Vírus | Nome no Windows Defender | O que faz | O programa original volta? |
| --- | --- | --- | --- |
| Synaptics (XRed) | Trojan:Win32/Asruex.A, TrojanDropper:Win32/Floxif | Embrulha cada `.exe` e se instala em `C:\ProgramData\Synaptics` | Sim, byte a byte |
| Nitol | DDoS:Win32/Nitol | Esconde um `lpk.dll` falso ao lado dos `.exe` e transforma o PC em robô de ataque DDoS | Não há original: os arquivos do vírus são apagados |

Toda a análise foi feita só lendo os bytes dos arquivos, sem executar nenhum deles.

## Vírus 1 — Synaptics (XRed)

O Synaptics não destrói os programas: ele guarda cada `.exe` original inteiro dentro de si, e por isso todos podem ser recuperados. É um worm escrito em Delphi que se disfarça de "Synaptics Pointing Device Driver", o driver de touchpad.

### Como ele age

1. Quando um `.exe` infectado é aberto, o vírus roda primeiro e depois executa o programa verdadeiro a partir de uma cópia oculta `._cache_<nome>.exe`. O usuário não percebe nada.
2. Ele se instala em `C:\ProgramData\Synaptics\Synaptics.exe` e se registra para iniciar com o Windows, em `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, com o nome "Synaptics Pointing Device Driver".
3. Ele vigia as pastas e infecta todo `.exe` novo ou aberto. Alguns arquivos foram infectados até 4 vezes seguidas.
4. Ele infecta planilhas do Excel com uma macro (planilha "Sayfa1", arquivo `~$cache1`) e pendrives com `autorun.inf`.
5. Ele traz um keylogger embutido e envia e-mails por `smtp.gmail.com` para `xredline1@gmail.com`, `xredline2@gmail.com` e `xredline3@gmail.com`.
6. Ele baixa atualizações de links do Google Drive, Dropbox e `xred.site50.net`.

### As duas variantes

| Variante | Como reconhecer | Onde está o original |
| --- | --- | --- |
| V1 — worm Delphi | Recurso `RCDATA` chamado `EXERESX`; versão "Synaptics Pointing Device Driver" | Intacto dentro do recurso `EXERESX` |
| V2 — crypter em C++ | Seção `.EBSS` com conteúdo embaralhado; versão "Synaptics Pointing Device Driver 1.0.0.4" | Dentro de um V1 completo, escondido na `.EBSS` |

### Como o original é recuperado

Na V2, a seção `.EBSS` passa por um XOR com a função `rand()` do Microsoft C e depois por uma compressão zlib. A semente do `rand()` é o próprio tamanho da seção, então a chave está sempre dentro do arquivo. Desfeito isso, aparece um V1 completo, e dentro dele o recurso `EXERESX` com o programa original. A ferramenta repete essas etapas até não sobrar nenhuma camada.

![Camadas do Synaptics: V2 contém V1, que contém o original](diagramas/camadas_synaptics.svg)

Um arquivo da variante 1 tem só as duas caixas de dentro; um da variante 2 tem as três.

## Vírus 2 — Nitol (lpk.dll)

O Nitol é um cavalo de Troia de origem chinesa que transforma o PC num robô de ataque DDoS. Ele não altera os executáveis: coloca ao lado deles um `lpk.dll` falso de 47.104 bytes, oculto, de sistema e somente leitura. O `lpk.dll` verdadeiro só existe em `C:\Windows\System32` e `SysWOW64` e tem de 2.560 a 3.072 bytes.

### Como ele age

1. **Sequestro de DLL:** ao abrir um `.exe` da mesma pasta, alguns programas carregam o `lpk.dll` da pasta em vez do verdadeiro. O falso repassa as funções para o `lpk.dll` real, então o programa funciona normalmente.
2. **Carga:** o `lpk.dll` falso grava um executável escondido ("server.EXE", 39 KB) na pasta temporária como `hrlXXXX.TMP` e o executa.
3. **Serviço falso:** a carga se instala como o serviço "Distribu*xxx* Transaction Coordinator Service", imitando o serviço legítimo do Windows, com um `.exe` de 6 letras aleatórias na pasta do sistema.
4. **Robô DDoS:** o PC passa a obedecer a um servidor de comando e a inundar sites de terceiros com requisições. Ele também coleta CPU, memória e versão do Windows.
5. **Propagação:** percorre todos os discos e pendrives e copia o `lpk.dll` para toda pasta que tem `.exe`. Com o WinRAR do PC, ele também enfia o `lpk.dll` dentro de arquivos `.rar` que têm executáveis.

![Ciclo do Nitol em 6 etapas](diagramas/ciclo_nitol.svg)

Apagar só o serviço não basta: enquanto houver um `lpk.dll` falso ao lado de um programa, o ciclo recomeça.

O perigo é maior em PCs com Windows XP ou 7. No Windows 10 o sequestro funciona com bem menos programas, mas isso não foi testado. O endereço do servidor de comando não foi encontrado: o único visível, `192.168.1.244`, é de rede local e deve ser um valor padrão.

## Vírus 3 — Mofksys (VB6)

O Mofksys (`Worm:Win32/Mofksys`) é um worm escrito em Visual Basic 6. Ele infecta um executável colando o próprio código na frente dele, e o programa original fica guardado no fim do arquivo.

### Formato de um arquivo infectado

| Parte | Conteúdo |
| --- | --- |
| Stub VB6 (~120 KB) | Seções `.text`, `.data` e `.rsrc`; importa `MSVBVM60.DLL`; módulos `mdlJoin`, `mdlPE`, `uExWatch`; versão "Project1 / TJprojMain.exe" |
| ~15 KB cifrados | Dados do próprio worm (iguais em todas as camadas) |
| Programa hospedeiro | O `.exe` original, intacto |
| Trailer de 25 bytes | 4 bytes com o tamanho do hospedeiro (little-endian) + 21 bytes de assinatura que começam com `10 0E` |

Tamanho `0` no trailer indica o Mofksys puro, sem hospedeiro. A ferramenta corta o hospedeiro pelo tamanho exato, então ele sai idêntico ao original, mesmo que tenha dados próprios no fim.

### Cascata com o Synaptics

Num PC com os dois vírus, um infecta o outro repetidamente. O arquivo `MDI_Transceiver_FC EN scv.exe` analisado tinha 12 camadas: Mofksys → Synaptics → Mofksys → … → Mofksys puro. No fundo não havia programa original: ele já tinha sido perdido antes de 26/08/2026. A ferramenta desmonta até 64 camadas.

### Persistência no sistema

- Executáveis falsos em `C:\Windows\Resources\Themes\explorer.exe` e `C:\Windows\Resources\svchost.exe`. Nenhum `.exe` legítimo do Windows fica nessa pasta.
- Os dois processos se vigiam (watchdog): quando um é encerrado, o outro o reabre. Por isso a ferramenta primeiro **nega a execução pela ACL** (`icacls /deny`, para Todos e SISTEMA), depois encerra os processos, assume a posse (`takeown`) e põe os arquivos na quarentena. A negação continua valendo dentro da quarentena.
- Entradas `Run`/`RunOnce`, serviços e tarefas agendadas apontando para `Windows\Resources`.
- Sabotagem do Defender: valores `Disable...` em `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` e `Start = 4` nos serviços `WinDefend`, `wscsvc` e `SecurityHealthService`. A ferramenta apaga só os valores que desligam a proteção (o resto da política pode ser de GPO legítima) e restaura o padrão do Windows (2, 2 e 3). Se a Proteção contra Adulteração impedir a alteração, reative pela Segurança do Windows.
- Programas infectados que um serviço reabre sozinho (ex.: `DXPSvc` → `Bosch\DXP\DXP.exe`, GM MDI). Esses serviços são parados durante a limpeza e religados no fim, se o executável ficou limpo.

## Indicadores de comprometimento

Qualquer um destes sinais num PC indica infecção. A ferramenta reconhece os arquivos pelo conteúdo, então os nomes servem só para inspeção manual.

| Vírus | Tipo | Indicador |
| --- | --- | --- |
| Synaptics | Pasta | `C:\ProgramData\Synaptics\Synaptics.exe` |
| Synaptics | Registro | Valor "Synaptics Pointing Device Driver" em `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Synaptics | Arquivos | `._cache_<nome>.exe` ocultos ao lado de executáveis; `autorun.inf` na raiz de pendrives |
| Synaptics | Versão do `.exe` | Empresa "Synaptics", descrição "Synaptics Pointing Device Driver", sem assinatura digital |
| Synaptics | Recurso / seção | Recursos `EXERESX`, `EXEVSNX`, `KBHKS`, `XLSM`; seção `.EBSS` |
| Synaptics | Rede | `xred.mooo.com`, `xred.site50.net`, `freedns.afraid.org`, `smtp.gmail.com` |
| Synaptics | E-mail | `xredline1@gmail.com`, `xredline2@gmail.com`, `xredline3@gmail.com` |
| Synaptics | Excel | Macro com planilha "Sayfa1" e arquivo `~$cache1` |
| Synaptics | SHA256 (amostra 3DSetup.exe) | `CD12EBD1ACDF7D34C1228D3BF6C48952D48DBD29BDEC00FE83031F3DE0527C1C` |
| Nitol | Arquivo | `lpk.dll` de 47.104 bytes, oculto + sistema + somente leitura, fora de `C:\Windows` |
| Nitol | SHA256 (`lpk.dll`) | `66975B087F8C67CA6FB9C06675800901DC8C2B38B90D59307656CCE592E667CF` |
| Nitol | Arquivo temporário | `hrl*.TMP` nas pastas `Temp` |
| Nitol | Serviço | Nome de exibição "Distribu*xxx* Transaction Coordinator Service" (o legítimo em português é "Coordenador de transações distribuídas") |
| Nitol | Compactados | `lpk.dll` dentro de `.rar` ou `.zip` |
| Mofksys | Arquivos | Qualquer `.exe` em `C:\Windows\Resources\` (ex.: `Themes\explorer.exe`, `svchost.exe`) |
| Mofksys | Registro | `Run`/`RunOnce`, serviço ou tarefa apontando para `Windows\Resources`; `Start = 4` em `WinDefend` |
| Mofksys | Versão do `.exe` | "Project1", nome original `TJprojMain.exe`, importa `MSVBVM60.DLL` |
| Mofksys | SHA256 (núcleo puro) | `5DE6C571F58BD190ACBCA32BB31DD28A73137FA2E9106A86FF9B3044DBA5860A` |

## A ferramenta AntiSynaptics

O `AntiSynaptics.exe` é um arquivo único de 9,5 MB, que não precisa de instalação nem de Python. Ele detecta pelo conteúdo dos arquivos, nunca pelo nome. Por isso o driver verdadeiro de touchpad Synaptics, o `lpk.dll` do Windows e o serviço MSDTC legítimo não são afetados.

SHA256 da versão atual: `1AF2FA40AD57A708137202904586A3D311A2D1D2AC3659257F1730BF6B549698`

### O que ele corrige

| Alvo | Ação |
| --- | --- |
| `.exe`, `.scr`, `.com` infectados pelo Synaptics | Restaura o original no mesmo lugar e com o mesmo nome, desfazendo todas as camadas |
| `._cache_<nome>.exe` | Se o `.exe` principal não existe mais, o cache vira o programa; senão, vai para a quarentena |
| Processo, pasta e registro do Synaptics | Finaliza o processo, remove `C:\ProgramData\Synaptics` e a entrada de inicialização |
| Planilhas do Excel | Remove a macro do vírus e salva como `.xlsx` |
| `autorun.inf` do vírus | Quarentena |
| `lpk.dll` falso e `hrl*.TMP` | Quarentena |
| Serviço falso do Nitol | Para, remove o serviço e põe o executável dele na quarentena |
| `lpk.dll` dentro de `.zip` e `.rar` | Retira só o `lpk.dll`; os outros arquivos internos ficam intactos. `.rar` exige o WinRAR instalado |
| `.exe` infectados pelo Mofksys | Restaura o hospedeiro, inclusive em cascata com o Synaptics; Mofksys puro vai para a quarentena |
| Mofksys em `C:\Windows\Resources` | Nega execução (ACL), finaliza os processos, assume a posse e põe na quarentena |
| Persistência do Mofksys | Remove `Run`/`RunOnce`, serviços e tarefas; desfaz a sabotagem do Defender |
| Serviços que reabrem `.exe` infectados | Para durante a limpeza e religa no fim, se o programa ficou limpo |

### Como usar

Dê duplo clique no `AntiSynaptics.exe`, aceite o pedido de Administrador e escolha uma opção:

- **1** — só verificar, sem alterar nada;
- **2** — verificar e limpar o computador inteiro: sistema, todos os HDs, SSDs, pendrives e HDs externos;
- **3** — verificar e limpar uma pasta ou pendrive, arrastando a pasta para a janela.

Unidades de rede e CD/DVD não entram na opção 2; para elas, use a opção 3.

### Linha de comando

| Comando | Efeito |
| --- | --- |
| `AntiSynaptics.exe` (sem opções, pelo prompt) | Só relatório: sistema e todos os discos |
| `AntiSynaptics.exe --limpar` | Limpa tudo |
| `AntiSynaptics.exe --limpar E:\` | Limpa só essa pasta ou pendrive, além do sistema |
| `--sem-sistema` | Não mexe em processos, serviços, registro nem ProgramData |
| `--quarentena <pasta>` | Usa outra pasta de quarentena |

### Quarentena e relatório

Nada é apagado de vez. Tudo o que for substituído ou removido vai para `<disco>:\Quarentena_Synaptics\<data_hora>\`, no mesmo disco do arquivo, com a extensão `.virus`. O relatório completo fica em `C:\Quarentena_Synaptics\<data_hora>\relatorio.txt`. Depois de testar os programas, a quarentena pode ser apagada.

## Procedimento de limpeza

Limpe o sistema antes dos arquivos, ou o vírus ativo volta a infectar o que foi restaurado. A opção 2 do menu já faz isso nessa ordem.

### Em cada PC

1. Copie o `AntiSynaptics.exe` de uma fonte limpa para uma pasta sem `lpk.dll`, como `C:\AntiSynaptics`. Não o abra direto de um pendrive ou pasta suspeita.
2. Confira o hash no PowerShell com `Get-FileHash .\AntiSynaptics.exe`. Ele deve ser igual ao SHA256 da seção anterior; se não for, a cópia foi infectada.
3. Rode a opção **1** para ver o tamanho do problema.
4. Rode a opção **2**, aceitando o pedido de Administrador.
5. Reinicie o PC e rode a opção **1** de novo. O resumo deve mostrar zero ameaças.
6. Teste os programas importantes do equipamento.
7. Depois que tudo funcionar, apague `<disco>:\Quarentena_Synaptics`.

### Pendrives e discos externos

Conecte-os a um PC já limpo e use a opção **3** em cada um. Faça o mesmo com qualquer mídia que tenha passado por um PC infectado.

### Cuidados

- O Synaptics infecta qualquer `.exe`, inclusive o `AntiSynaptics.exe`. A ferramenta confere a si mesma ao abrir e se recusa a rodar se tiver sido infectada.
- Se aparecer `[BLOQUEADO PELO ANTIVIRUS]`, o Windows Defender apagou o arquivo infectado antes que o original fosse recuperado. Restaure-o em Segurança do Windows → Histórico de proteção e rode a ferramenta de novo.
- Troque as senhas que foram digitadas em PCs com o Synaptics ativo, porque o keylogger pode tê-las enviado.
- PCs com Windows XP ou 7 são os mais expostos ao Nitol e devem ser limpos primeiro.

## Validação e testes

Os programas recuperados são idênticos aos originais, comprovado por quatro métodos independentes.

| Método | Resultado |
| --- | --- |
| Comparar com originais limpos do Dropbox | `3DSetup.exe`, `vcredist2008_9.0.30729.exe` e `HomePage.exe` idênticos byte a byte (mesmo SHA256) |
| Assinatura digital dos fabricantes (Intel, Realtek, Dell/Kingsoft, Microsoft, TeamViewer, Skype, WinRAR e outros) | 60 válidas e nenhuma `HashMismatch`; as 9 com erro têm certificado expirado ou de repack |
| Comparar com cópia limpa já existente no disco | `setup.exe` do H3DA idêntico a `D:\Programas\LH3D\setup.exe` |
| Hash esperado, calculado antes da limpeza | 161 de 161 arquivos restaurados idênticos |

### Resultado no disco D:

| Item | Synaptics | Nitol |
| --- | --- | --- |
| Executáveis verificados | 294 | — |
| Infectados encontrados | 169 (até 4 camadas) | 82 `lpk.dll` falsos |
| Recuperados | 169 de 169 | — |
| Compactados contaminados | — | 5 (`.rar` e `.zip`) |
| Varredura depois da limpeza | 0 ameaças | Ainda não limpo |

Nos testes do Nitol, o ZIP de 174 MB manteve os outros 1.118 arquivos com o mesmo CRC, e nos 3 RAR só o `lpk.dll` saiu. O `lpk.dll` verdadeiro do Windows e os serviços legítimos não foram acusados. O Windows Defender confirmou as duas famílias e não acusou nada no `AntiSynaptics.exe`.

## Limitações e pendências

- [ ] Limpar o Nitol do disco D:. Até agora só foi gerado o relatório.
- [ ] Rodar a opção 2 como Administrador neste PC, para cobrir o C: e as lixeiras do D:.
- [ ] Testar o `Aligner.exe` e o `HomePage.exe` restaurados no equipamento.
- [ ] Limpar os pendrives e os outros PCs atendidos.

O que a ferramenta ainda não cobre ou não foi testado:

- A remoção real do serviço falso do Nitol e a limpeza de sistema do Synaptics só foram testadas em modo relatório, porque este PC não tinha os vírus ativos.
- A autoverificação do `AntiSynaptics.exe` infectado não pôde ser simulada.
- Arquivos `.7z` não são verificados, e `.rar` com senha precisam de limpeza manual.
- Planilhas `.xls` antigas só são detectadas; a macro precisa ser removida à mão.
- O servidor de comando do Nitol não foi identificado.
