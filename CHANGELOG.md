# Histórico de versões

## Não lançado

### Corrigido

- **Quarentena apagava arquivos em caminhos longos.** Num PC atendido, dois `lpk.dll` do Nitol em backups de alinhadores (caminhos de 253 e 258 caracteres) viraram "APAGADO": dentro da quarentena o caminho passava de 300 caracteres e a cópia falhava. Agora caminhos longos vão para `Quarentena\<data>\caminhos_longos\` com nome curto e o original anotado em `indice.txt`; se mover falhar, copia e apaga; só apaga sem cópia se a cópia for impossível, e diz isso no status.
- **Investigação de fraude, falsos alarmes vistos em casos reais:**
  - "Defender desligado" quando outro antivírus (Avast, AVG...) está ativo, o que é normal; agora consulta a Central de Segurança do Windows;
  - proxy do WinHTTP acusado sem proxy configurado;
  - drivers do Windows (`\SystemRoot\...`, `system32\...`, `\??\...`) e o driver do Defender tratados como "pasta gravável";
  - atalho de programa instalado por MSI (ícone em `C:\Windows\Installer\{GUID}\`);
  - ferramenta remota com 0 bytes (cópia que não terminou) como "sem assinatura";
  - `.js` de projetos dentro de subpastas de Downloads como "anexo de phishing" (agora só scripts soltos na raiz de Downloads/Área de Trabalho).

### Adicionado

- Investigação de fraude: mais ferramentas de acesso remoto reconhecidas: **Alpemix**, Getscreen, RemotePC, Tactical RMM e a Assistência Rápida do Windows.

- **Opção [3] não recuperava arquivos que o Defender chama de `Asruex` ou `Floxif`.** Em algumas máquinas o Defender dá esses nomes ao Synaptics: nos PCs atendidos, 7 arquivos detectados como `Trojan:Win32/Asruex.A` (entre eles um AnyDesk, que voltou com a assinatura válida) e o `3DSetup.exe` (`Floxif`) eram Synaptics. A opção [3] passa a buscar esses nomes também; só recupera o que tiver uma família conhecida por dentro.

### Adicionado

- [docs/ROADMAP.md](docs/ROADMAP.md): plano de evolução guiado por casos reais, com o processo para tratar um caso novo.
- Roadmap: o `Cloxer` visto num PC atendido era falso positivo (dump do `ntdll.dll` feito com o Scylla; código idêntico ao original da Microsoft depois de corrigir a relocação).

## 3.5.0 — 2026-12-11

Resposta a um caso real: num PC usado para acessar o banco, transferências não autorizadas começaram logo após o login. O responsável era um agente de acesso remoto disfarçado de software corporativo.

### Adicionado

- **Agentes de acesso remoto de fraude bancária** (`Motor/Sistema/AgentesRemotos.cs`, `Fases/0-AgentesRemotos.cs`), começando pelo **InfraSync** ("Infra-Sync Enterprise Agent"):
  - reconhecido por indicadores: executável, instalador `IS-Setup-<versão>-<id>.exe`, pasta `%ProgramData%\InfraSync`, tarefas "InfraSync Agent …", parâmetros `-connect-daemon` e `-verify-agent … -allow-unsigned` (pegam cópias renomeadas), entrada em "Programas e Recursos", SHA-256 e servidor `142.93.132.27`;
  - limpeza na ordem certa: **tarefas primeiro** (a "Recovery" o reinstalaria), serviços, processo, arquivos para a quarentena, "Programas e Recursos" e **bloqueio do servidor no Firewall do Windows**;
  - aviso em vermelho no fim, com os passos para banco, senhas e preservação de provas.
- **Anexos `.hta` de phishing** nas pastas do usuário (Downloads, Área de Trabalho, Documentos, AppData) vão para a quarentena.
- **Opção [5] do menu:** investigação de fraude bancária, somente leitura.
- **`scripts/triagem/Investigar-Fraude-Bancaria.ps1`** (e `Executar-Investigacao-Fraude.cmd`), cerca de 40 s: ferramentas de acesso remoto e seus **logs de conexão**, programas de terceiros sem assinatura (em execução, conectados, na inicialização e em AppData/Temp/ProgramData), DLL ao lado de programa assinado, extensões de navegador, atalhos adulterados, proxy/PAC, `hosts`, DNS, certificados raiz, Warsaw, Defender, RDP, contas e histórico do PowerShell.

### Observações

- Sem a amostra do agente, a detecção é por indicadores desta campanha. Quando houver amostra, ela será reforçada com detecção estrutural, como nas outras famílias.
- O `birdid-sign-plugin.exe` (BirdID/Soluti), inicialmente suspeito, foi analisado e é legítimo.

## 3.4.0 — 2026-12-11

Unificação com a versão em Python (`legado/python/`), feita em paralelo num outro PC. Tudo o que só ela tinha passou para cá.

### Adicionado

- **Synaptics V2** (crypter em C++, versão "1.0.0.4"): o Synaptics inteiro fica cifrado na seção `.EBSS` (XOR com o `rand()` do Microsoft C, semente = tamanho da seção, + zlib). Antes, esses arquivos passavam como limpos.
- **Família Nitol** (`DDoS:Win32/Nitol`):
  - `lpk.dll` falso (sequestro de DLL) e robô DDoS reconhecidos pelo conteúdo e postos na quarentena; os `lpk.dll`/`usp10.dll` verdadeiros do Windows não são afetados;
  - a varredura inclui os nomes `lpk.dll`, `usp10.dll` e `hrl*.tmp`, além das extensões de executável;
  - serviço falso "Distribu… Transaction Coordinator Service" removido;
  - `lpk.dll` retirado de dentro de `.zip` (o resto do pacote fica igual) e de `.rar`, com o `Rar.exe` do WinRAR. O WinRAR só é usado se estiver limpo e sem `lpk.dll` falso ao lado.
- **Fase 0, contenção**, antes de finalizar qualquer processo:
  - **watchdog do Mofksys:** os `explorer.exe`/`svchost.exe` falsos de `%windir%\Resources` se reabrem um ao outro. A execução deles é negada pela ACL (`icacls /deny` para Todos e SISTEMA, pelos SIDs, que funcionam em qualquer idioma do Windows); só então os processos são finalizados e a posse é assumida (`takeown`);
  - **serviços que reabrem programas infectados** (ex.: `DXPSvc` → `Bosch\DXP\DXP.exe`, GM MDI) são parados durante a limpeza e religados no fim, se o programa ficou limpo.
- **Serviços dos vírus:** serviços com o executável em `Windows\Resources` ou que são arquivo de vírus são parados e removidos (antes, só tarefas agendadas).
- **Sabotagem do Defender** tratada pela própria ferramenta: remove só os valores de política que desligam a proteção (o resto pode ser GPO legítima) e volta `Start = 4` ao padrão (`WinDefend` 2, `wscsvc` 2, `SecurityHealthService` 3). O script `Reativar-Defender` continua para o resto.
- **Office:** `AccessVBOM = 1` também é restaurado (0).
- **Planilhas:** `.xls` antigas com a macro são detectadas (só relatório: abrir com macros desativadas e salvar como `.xlsx`). Mais marcas da macro (`Sayfa1`, `Dropbox - Error`…; basta encontrar duas).
- **Testes sintéticos** (`tests/AntiSynaptics.Tests/TestesSinteticos.cs`): rodam sem amostras, inclusive no CI.

### Validado

- Nenhum falso positivo em 32.171 executáveis e DLLs de `System32`, `SysWOW64` e `Program Files`.
- Um `lpk.dll` do Nitol real (SHA-256 `66975B08…`, 47.104 bytes) foi detectado num disco D:.

## 3.3.0 — 2026-12-05

### Corrigido

- **A opção [3] devolvia o `Synaptics.exe` para `C:\ProgramData\Synaptics`.** A recuperação da quarentena do Defender colocava de volta, no caminho original, um arquivo detectado nessa pasta, e a cada execução ele era removido e devolvido de novo. Agora nada é devolvido para locais ou nomes do vírus (`ProgramData\Synaptics`, `Windows\Resources`, `._cache_*`, `Synaptics.exe`); o arquivo fica só em `Recuperados`. Encontrado numa análise independente feita com o GitHub Copilot.
- **Zips grandes:** itens que não são executáveis, planilhas nem zip (ex.: calibrações `.bin` de vários GB) são copiados direto, sem carregar tudo na memória.

### Alterado

- **Opção [4]:** teclar ENTER sem digitar nada abre a janela "Procurar pasta" do Windows. Arrastar uma pasta para dentro da janela do console não funciona, porque o Windows bloqueia arrastar e soltar do Explorador para programas elevados (UIPI). Arrastar sobre o ícone do `.exe` continua funcionando.
- No modo pasta, a mensagem final não diz mais "Computador limpo", porque só a pasta escolhida foi verificada.
- **Script de reparo:** para logo se houver reinício pendente do Windows (antes, o SFC e o DISM rodavam à toa), reativa os serviços do Windows Update se estiverem desativados e, com uma ISO, escolhe o índice da mesma edição instalada.
- O resumo final avisa que "RESTAURADO" significa vírus removido, não que o programa (crack, keygen, instalador sem assinatura) seja confiável.

## 3.2.0 — 2026-12-05

### Adicionado

- **Verificar ou limpar somente uma pasta (ou arquivo):**
  - arraste a pasta ou o arquivo sobre o ícone do `AntiSynaptics.exe`; ou
  - use a nova opção **[4]** do menu e arraste a pasta para dentro da janela.

  Nesse modo, só a pasta escolhida é verificada; as etapas do PC inteiro (processos, inicialização automática e arquivos do sistema) não rodam.

## 3.1.0 — 2026-12-05

### Corrigido

- **Neshta: a chave varia de arquivo para arquivo.** A semente do gerador é o valor no byte 1234 do original. Na 3.0, a semente fixa em 0 só decifrava parte dos arquivos; no PC infectado, 558 falharam, quase todos em `C:\Program Files (x86)` (Edge, WebView2, Ford IDS, VCX, Autel, Bosch).
- **Identificação da cópia:** o log passa a registrar o SHA-256 do `AntiSynaptics.exe` usado.

## 3.0.0 — 2026-12-05

### Adicionado

- **Família Neshta** (`Virus:Win32/Neshta`, 41.472 bytes), encontrada num PC real junto com o Synaptics e o Mofksys.
  - **Recuperação do original:** o vírus sobrescreve o início do programa e guarda esses bytes no fim do arquivo. Os primeiros 1.000 estão cifrados com XOR, usando a sequência `Random(255)` do Delphi. A semente é o valor no byte 1234 do próprio original, que fica fora da parte cifrada. O AntiSynaptics remonta o original byte a byte; isso foi confirmado em 7 amostras reais com sementes diferentes.
  - **Associação dos `.exe`:** o Neshta a sequestra (`svchost.com "%1" %*`) para que todo programa aberto passe por ele. O AntiSynaptics corrige a associação primeiro e só depois remove o `svchost.com`. Na ordem inversa, nenhum programa abriria.
  - **Arquivos do vírus:** `directx.sys`, `tmp5023.tmp` e a pasta `3582-490` vão para a quarentena.
- **Camadas de Neshta sobre Neshta** e intercaladas com Synaptics: por exemplo, o driver FTDI `CDM21228_Setup.exe` (Neshta + Synaptics + Neshta) voltou com a assinatura válida da FTDI.
- **Zips incompletos** (download interrompido) agora são reconhecidos na hora e aparecem no relatório como `ZIP_INCOMPLETO`. Antes, a biblioteca de zip varria o arquivo inteiro, o que levava minutos em zips de vários GB.
- **Desempenho:** em arquivos de até 300 MB as camadas são removidas em memória, com uma única gravação. Arquivos da Lixeira com 23 camadas levam cerca de 10 s cada.
- **Visibilidade:** a barra de título mostra o arquivo em análise, e arquivos acima de 100 MB aparecem na tela.
- **Ícone do programa** (`assets/AntiSynaptics.ico`), gerado por `scripts/gerar-icone.ps1`.
- **Scripts de resposta a incidente** em `scripts/triagem/`:
  - `Conter-Ameacas` contém o Neshta e o njRAT. Antes de finalizar o njRAT, verifica se ele está marcado como processo crítico, porque finalizá-lo assim causaria tela azul.
  - `Reparar-Windows` roda SFC e DISM e re-registra a busca e o menu Iniciar.
- **Triagem:**
  - reconhece o Neshta e a associação dos `.exe` sequestrada;
  - lista executáveis `.com` na pasta do Windows;
  - reconhece mais ferramentas automotivas: Bosch/Vetronix, GM MDI, JLR SDD, Ford IDS e Facilitador SPS;
  - ignora os próprios scripts da ferramenta.
- O Defender também é consultado pelos nomes `Neshta` e `AutoRun`. É assim que o Defender chama o Synaptics em algumas máquinas.

## 2.1.0 — 2026-12-05

### Corrigido

- **Limite de camadas** ampliado de 10 para 64. Num PC real havia arquivos na Lixeira com mais de 10 camadas alternadas de Synaptics e Mofksys.
- **Arquivos que são só vírus** depois de tiradas as camadas agora vão para a quarentena, em vez de aparecer como FALHA. Dentro de `.zip`, são removidos do pacote.
- **Caches com nome de vírus** (ex.: `._cache_Synaptics.exe`) não são mais restaurados com esse nome: vão para a quarentena.
- **Driver oficial do touchpad Synaptics** (`C:\Program Files\Synaptics\SynTP`) protegido: uma entrada de inicialização chamada "Synaptics Pointing Device Driver" só é tratada como do vírus se o programa de destino não tiver assinatura digital válida.

### Adicionado

- **Script de triagem** ([scripts/triagem/](scripts/triagem/)), somente leitura, para procurar outras ameaças:
  - desempenho por processo (CPU, RAM e disco/IO) e saúde dos discos;
  - processos, inicialização automática, serviços, drivers, WMI, Defender e rede;
  - investigação detalhada de processos suspeitos e de todos os de risco ALTO;
  - ferramentas automotivas identificadas automaticamente e marcadas como PRESERVAR;
  - relatório em `C:\Triagem_<PC>_<data>.txt`.
- **Diagnóstico de arquivos** (`Executar-Diagnostico.cmd`), somente leitura:
  - estrutura interna, árvore completa de recursos e posição das marcas de vírus;
  - executáveis embutidos e textos internos, com Base64 decodificado.
- **Remoção dos updaters sem assinatura** (`Executar-Remocao-Updaters.cmd`):
  - só age se o hash for exatamente o do relatório;
  - move para a quarentena e desativa serviços e tarefas, de forma reversível.

## 2.0.0 — 2026-12-05

### Adicionado

- **Família Synaptics (XRed):**
  - recupera o original a partir do recurso `EXERESX`;
  - detecta o `Synaptics.exe` sem original;
  - trata a pasta `C:\ProgramData\Synaptics`, os arquivos `._cache_*.exe` e `~$cache1`;
  - remove `autorun.inf` maliciosos;
  - remove a entrada de inicialização `Synaptics Pointing Device Driver`.
- **Planilhas do Excel:** remove a macro do Synaptics e devolve a planilha como `.xlsx`. Restaura `VBAWarnings` no Office.
- **Arquivos `.zip`:**
  - são refeitos em memória com os originais regenerados, inclusive zip dentro de zip;
  - o zip nunca é apagado: se não puder ser limpo, é renomeado com um aviso.
- **Infecções em camadas**, inclusive de famílias diferentes, são removidas uma a uma.
- **Autoverificação:** recusa rodar como `._cache_` (sinal de cópia infectada pelo Synaptics).
- **Testes automatizados** com as amostras reais, processadas em memória.
- **Documentação** dos vírus e dos danos que podem causar ([docs/Documentacao-Virus.html](docs/Documentacao-Virus.html)).

### Alterado

- O projeto passou a se chamar **AntiSynaptics**.
- O código foi organizado por família e por fase, com uma classe parcial por arquivo.

## 1.0.0 — 2026-12-05

- Primeira versão, com o nome **AntiMofksys**: família Mofksys (stub VB6 `TJprojMain`).
- Recuperação do original pelo trailer ou pela assinatura digital.
- Fases de processos, inicialização automática, componentes, varredura e quarentena do Defender.
- Autoverificação da própria cópia e aviso de mídia gravável.
