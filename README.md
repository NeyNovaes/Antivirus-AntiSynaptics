<p align="center"><img src="assets/AntiSynaptics.png" width="128" alt="Ícone do AntiSynaptics"></p>

# AntiSynaptics

Ferramenta para Windows que **remove os vírus Synaptics, Mofksys, Neshta e Nitol e recupera os programas e planilhas originais**, em vez de apagá-los. Também remove o **acesso remoto usado em fraude bancária** (ex.: InfraSync) e investiga PCs onde houve transferências não autorizadas.

Os vírus se escondem dentro de executáveis legítimos. O programa original continua inteiro dentro do arquivo infectado. O AntiSynaptics localiza esse original, recorta-o byte a byte e devolve ao lugar. A assinatura digital do fabricante volta a ser válida.

- **Executável único**, sem instalação, roda com dois cliques (Windows 7 a 11, .NET Framework 4.5+).
- **Recupera em vez de apagar:** programas `.exe`, planilhas do Excel e arquivos `.zip`.
- **Trata infecções em camadas**, quando o mesmo arquivo foi infectado por vários vírus (já vistas 23 camadas).
- **Somente leitura sobre o que analisa:** nunca executa os arquivos verificados.
- **Protege a si mesma:** recusa-se a rodar se a própria cópia tiver sido adulterada.

> Os detalhes sobre o que cada vírus faz e os danos que podem causar estão em [docs/Documentacao-Virus.html](docs/Documentacao-Virus.html).

## Vírus tratados

| Família | Como infecta | Como o AntiSynaptics recupera |
|---|---|---|
| **Synaptics** (XRed) | Guarda o programa original como recurso `EXERESX` dentro do vírus. Usa a pasta `C:\ProgramData\Synaptics`, cria `._cache_*.exe` e infecta planilhas com uma macro. | Extrai o recurso `EXERESX`. Remove a macro e converte a planilha para `.xlsx` (`.xls` antigo: só detecta). |
| **Synaptics V2** (crypter C++) | Guarda um Synaptics inteiro, cifrado e comprimido, na seção `.EBSS`. | Decifra (XOR com o `rand()` do MSVC, semente = tamanho da seção) e descomprime; depois trata o Synaptics de dentro. |
| **Neshta** (2005, 41.472 bytes) | Sobrescreve o início do programa e guarda esses bytes no fim, com os primeiros 1.000 cifrados. Também sequestra a abertura de todos os `.exe` via `C:\Windows\svchost.com`. Infecta inclusive `C:\Program Files (x86)` (Edge, WebView2, ferramentas automotivas). | Decifra (XOR com a sequência `Random(255)` do Delphi, com a semente lida no byte 1234 do original) e remonta o original. Corrige a associação dos `.exe` antes de remover o `svchost.com`. |
| **Mofksys** (`TJprojMain`) | Coloca um stub em Visual Basic 6 na frente do original e anota o tamanho dele no final do arquivo. Instala `explorer.exe`/`svchost.exe` falsos em `C:\Windows\Resources`, que se vigiam, e desliga o Defender. | Localiza o executável embutido e usa o tamanho anotado; se ele faltar, usa a assinatura digital. Bloqueia a execução pela ACL antes de finalizar os processos do watchdog. |
| **Agentes de fraude bancária** (ex.: InfraSync) | Programa de acesso remoto disfarçado de "agente corporativo de TI", instalado por um anexo `.hta` de phishing. Tarefas agendadas o reinstalam; ele conecta a um servidor externo e o golpista usa a sessão do banco aberta no PC. | Não há original: por **indicadores** (nome, pasta, tarefas, parâmetros de linha de comando, SHA-256, servidor), apaga as tarefas, finaliza o processo, põe os arquivos na quarentena, remove de "Programas e Recursos" e bloqueia o servidor no firewall. O `.hta` vai para a quarentena. |
| **Nitol** (`DDoS:Win32/Nitol`) | Não infecta programas: coloca um `lpk.dll` falso ao lado deles (sequestro de DLL), instala o serviço falso "Distribu… Transaction Coordinator Service" e enfia o `lpk.dll` em `.rar` e `.zip`. | Põe na quarentena o `lpk.dll`, a carga `hrl*.TMP` e o executável do serviço, e remove o serviço. Tira o `lpk.dll` de dentro de `.zip` e `.rar` (este com o WinRAR do PC). |

## Como usar

1. Baixe `AntiSynaptics.exe` em [Releases](../../releases) ou [compile](#compilar).
2. Copie para um **pendrive com trava física de gravação** (ou CD/DVD).
3. No computador suspeito, dê dois cliques em `AntiSynaptics.exe` e aceite o pedido de administrador.
4. Escolha no menu:

   | Opção | O que faz |
   |---|---|
   | **[1] Verificar** | Só mostra o que está infectado. Não altera nada. |
   | **[2] Verificar e limpar** | Recupera os programas, planilhas e zips originais. |
   | **[3] Limpar e recuperar do Defender** | Também desinfeta e devolve arquivos que o Windows Defender já colocou em quarentena. |
   | **[4] Somente uma pasta** | Verifica ou limpa só a pasta ou arquivo escolhido: cole o caminho ou tecle ENTER para escolher numa janela. |
   | **[5] Investigar fraude bancária** | Somente leitura: roda a [investigação de fraude](#investigação-de-fraude-bancária) e gera o relatório em `C:\Fraude_<PC>_<data>`. |

   Atalho: arrastar uma pasta ou arquivo **sobre o ícone** do `AntiSynaptics.exe` abre direto no modo de pasta.

5. Rode **[1]** de novo para confirmar. Se a ferramenta pedir, reinicie e rode de novo.
6. **Troque as senhas** usadas no computador: o Synaptics captura o que é digitado.

Linha de comando (opcional):

```
AntiSynaptics.exe [/verificar | /limpar] [/defender] [/rede] [/caminho PASTA ...] [/saida PASTA] [/sem-pausa]
```

### O que a limpeza faz

0. **Contenção:**
   - para os serviços de outros programas que reabrem um `.exe` infectado (ex.: `DXPSvc` da Bosch); eles são religados no fim, se o programa ficou limpo;
   - desarma o watchdog do Mofksys: nega a execução pela ACL, finaliza os processos de `%windir%\Resources` e assume a posse dos arquivos;
   - remove agentes de acesso remoto de fraude bancária: tarefas primeiro (para não se reinstalarem), depois processo, arquivos, "Programas e Recursos" e bloqueio do servidor no firewall.
1. **Processos:** finaliza processos de executáveis infectados e dos vírus.
2. **Inicialização e configurações:**
   - remove entradas Run/RunOnce, Winlogon, serviços e tarefas agendadas que apontam para os vírus, inclusive o serviço falso do Nitol;
   - corrige a associação dos `.exe` sequestrada pelo Neshta;
   - desfaz a sabotagem do Defender: apaga só os valores de política que desligam a proteção e volta o `Start` de `WinDefend`, `wscsvc` e `SecurityHealthService` ao padrão;
   - restaura a proteção de macros do Office (`VBAWarnings` e `AccessVBOM`).
3. **Arquivos dos vírus:**
   - `C:\ProgramData\Synaptics` e `%TEMP%\~$cache1`;
   - executáveis em `%windir%\Resources`;
   - `svchost.com` e demais arquivos do Neshta;
   - carga `hrl*.TMP` do Nitol.
4. **Varredura de todos os discos e pendrives:**
   - **`.exe`:** o original é regenerado;
   - **planilhas:** a macro é removida;
   - **`lpk.dll` falso (Nitol):** vai para a quarentena;
   - **`.rar`:** só o `lpk.dll` do Nitol é retirado, com o `Rar.exe` do WinRAR (conferido antes: um WinRAR infectado não é usado);
   - **`.zip`:** o zip é refeito com os originais, inclusive zip dentro de zip. **Ele nunca é apagado.** Se não puder ser limpo, é renomeado com o aviso `[CUIDADO - CONTEM VIRUS - use o AntiSynaptics]`;
   - **`._cache_`:** os arquivos que o Synaptics deixa são tratados;
   - **`autorun.inf`:** os maliciosos são removidos.
5. **Opcional:** recupera arquivos da quarentena do Windows Defender.

Tudo fica registrado no computador atendido:

| Local | Conteúdo |
|---|---|
| `C:\AntiSynaptics\Relatorios\<PC>_<data>\` | `relatorio.csv` e `log.txt` |
| `C:\AntiSynaptics\Quarentena\<data>\` | Cópia inerte (`.vir`) de cada arquivo infectado substituído |

### Proteção da própria ferramenta

Nenhum programa é imune a vírus só por software: um vírus com privilégio de administrador consegue remover o atributo "somente leitura". Por isso o AntiSynaptics combina:

- **Mídia protegida contra gravação**, a única proteção absoluta. A ferramenta avisa se a mídia aceita gravação.
- **Autoverificação ao abrir:** recusa-se a rodar se ela mesma estiver infectada, se tiver sido aberta por um arquivo infectado ou se estiver rodando como `._cache_`.
- **SHA-256 exibido na tela**, para comparar com o `SHA256.txt` da versão publicada.
- **Nenhum `.exe` analisado é executado.** Os `.zip` são processados só em memória.

## Triagem de outras ameaças

O AntiSynaptics trata quatro famílias específicas. Para procurar **outros** programas maliciosos em execução, use o script de triagem em [scripts/triagem/](scripts/triagem/). Ele é **somente leitura**: não altera, não finaliza e não apaga nada.

1. Dê dois cliques em `Executar-Triagem.cmd` e aceite o pedido de administrador.
2. Se quiser a investigação detalhada de um processo suspeito, digite o nome dele (ex.: `Windows.exe`).
3. O relatório fica em `C:\Triagem_<PC>_<data>.txt`. Os detalhes ficam na pasta e no `.zip` de mesmo nome.

O que a triagem analisa:

- **Desempenho:** CPU, RAM e disco, por processo e do sistema, e a saúde dos discos.
- **Processos:** assinatura, local de execução, nomes que imitam o Windows, comandos ocultos, conexões externas e portas de mineração.
- **Inicialização automática:** Run, pasta Inicializar, tarefas agendadas, serviços, drivers, Winlogon, IFEO e WMI.
- **Defender e rede:** exclusões e detecções do Windows Defender, DNS, arquivo hosts e proxy.
- **Arquivos recentes** em pastas de usuário.
- **Investigação detalhada:** origem do download, quem iniciou o processo, DLLs carregadas, hashes e primeira execução.

### Investigação de fraude bancária

Para o caso "alguém acessou o banco neste PC e logo houve transferências não autorizadas", use `Executar-Investigacao-Fraude.cmd` (também somente leitura, cerca de 1 minuto). Ele procura:

- ferramentas de acesso remoto (AnyDesk, TeamViewer, RustDesk, NetSupport, VNC...) e copia os **logs de conexão** delas (IDs e horários de quem entrou);
- programas de terceiros **sem assinatura** em execução, com conexão, na inicialização e logo na entrada de AppData/Temp/ProgramData; DLL sem assinatura ao lado de programa assinado (sequestro de DLL);
- extensões de navegador fora da loja ou forçadas por política, e atalhos com `--load-extension`;
- proxy/PAC, `hosts` desviando sites de banco, DNS e certificados raiz recentes;
- Warsaw desligado, Defender desligado ou com exclusões, logons por RDP, contas criadas e histórico do PowerShell.

Relatório em `C:\Fraude_<PC>_<data>\relatorio.txt`, do risco ALTO para o INFO, com os CSVs e os logs copiados.

**Ferramentas automotivas** (WinOLS, KESS/KTAG, PCMFlash, Autotuner, interfaces J2534, drivers FTDI/CH340 etc.) são identificadas automaticamente e marcadas como **PRESERVAR**.

## Compilar

Não precisa de Visual Studio, SDK nem internet: o compilador C# do .NET Framework já vem no Windows.

```
compilar.cmd     -> dist\AntiSynaptics.exe + LEIA-ME.txt + Documentacao-Virus.html + SHA256.txt
testar.cmd       -> compila e executa os testes do motor
```

O código segue o C# 5 para compilar com o `csc.exe` nativo do Windows.

## Testes

`testar.cmd` executa:

- os **testes completos**, com as amostras reais em `amostras/`. Elas **não são versionadas**; veja [amostras/README.md](amostras/README.md);
- os **testes sintéticos**, sempre: arquivos montados em memória com o formato de cada vírus, usando o `notepad.exe` como "programa original";
- os **testes de arquivos limpos do Windows** (falsos positivos), sempre.

As amostras são lidas de dentro dos `.zip` e processadas **só em memória**. Os testes cobrem:

- recuperação idêntica, byte a byte, do original assinado pelas duas famílias;
- arquivo sem o trailer do Mofksys;
- Synaptics sem original (`Synaptics.exe`);
- infecção em camadas (Mofksys sobre Synaptics, Mofksys → V2 → Mofksys);
- Synaptics V2 (`.EBSS`), Mofksys puro, trailer do Mofksys e programa com dados próprios no fim;
- Nitol (`lpk.dll` falso e robô), inclusive `lpk.dll` dentro de zip, e os `lpk.dll`/`usp10.dll` verdadeiros do Windows;
- planilha `.xls` antiga e marcas fracas da macro;
- planilha com a macro;
- zip simples, zip composto e zip dentro de zip;
- ausência de falsos positivos em arquivos do Windows.

## Estrutura

```
src/AntiSynaptics/
  Program.cs              entrada, argumentos, menu e fluxo
  AutoProtecao.cs         autoverificacao, elevacao, processos
  Classificacao.cs        classificacao e locais suspeitos
  Relatorio.cs            log, relatorio CSV e console
  Fases/                  0-Contencao, 1-Processos ... 5-Defender (uma fase por arquivo), Rar.cs
  Motor/
    Motor.cs              Analisar(), Desinfetar(): despacho entre familias
    Tipos.cs              TipoArquivo, Resultado
    Familias/             Neshta.cs, Mofksys.cs, SynapticsV2.cs, Synaptics.cs, Nitol.cs (uma por arquivo)
    Formatos/             FormatoPe.cs, Planilhas.cs, Zip.cs
    Sistema/              ArquivosSistema.cs, Assinatura.cs (WinVerifyTrust)
tests/AntiSynaptics.Tests/Testes.cs
scripts/triagem/          triagem, diagnostico, contencao e reparo (PowerShell)
scripts/gerar-icone.ps1   gera o icone (assets/)
assets/                   icone do programa
docs/                     documentacao dos virus, LEIA-ME do usuario, arquitetura
amostras/                 amostras locais para testes (ignoradas pelo git)
legado/python/            primeira versao, em Python (referencia; substituida por esta)
```

Detalhes e o passo a passo para adicionar uma nova família de vírus estão em [docs/ARQUITETURA.md](docs/ARQUITETURA.md). O plano de evolução está em [docs/ROADMAP.md](docs/ROADMAP.md).

## Aviso

O AntiSynaptics trata **apenas as famílias listadas acima**. Ele não substitui um antivírus. Mantenha o Windows Defender ativo e use a opção **[1] Verificar** antes de limpar.
