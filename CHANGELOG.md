# Histórico de versões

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
