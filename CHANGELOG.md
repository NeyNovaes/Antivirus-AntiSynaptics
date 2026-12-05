# Histórico de versões

## Não lançado

### Adicionado

- **Script de triagem** ([scripts/triagem/](scripts/triagem/)), somente leitura, para procurar outras ameaças:
  - desempenho por processo (CPU, RAM e disco/IO) e saúde dos discos;
  - processos, inicialização automática, serviços, drivers, WMI, Defender e rede;
  - investigação detalhada de processos suspeitos e de todos os de risco ALTO;
  - ferramentas automotivas identificadas automaticamente e marcadas como PRESERVAR;
  - relatório em `C:\Triagem_<PC>_<data>.txt`.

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
