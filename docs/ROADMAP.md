# Roadmap do AntiSynaptics

Plano de evolução **sem pressa**, guiado por casos reais. A regra geral: **cada mudança nasce de uma situação real** (um PC atendido, uma amostra, um relatório), é testada com essa situação e fica registrada no [RELATORIO-INCIDENTE.md](RELATORIO-INCIDENTE.md).

As fases são uma ordem sugerida, não um calendário. Um caso real urgente sempre passa na frente.

---

## Como tratar um caso real novo

Este é o processo que gerou as versões 2.0 a 3.5, e deve continuar assim:

1. **Conter:** desconectar o PC da rede e, se houver dinheiro envolvido, avisar o banco antes de qualquer análise.
2. **Coletar sem executar:**
   - rodar a opção **[1]** (verificar) e a **[5]** (investigação de fraude);
   - guardar os relatórios;
   - copiar os arquivos suspeitos para um **zip com senha** em `amostras\`. Com senha, o antivírus não os apaga, e a análise é feita em memória.
3. **Analisar:** identificar a família ou o agente, sempre lendo os bytes, nunca executando.
4. **Implementar:** a família vai em `Motor/Familias/` (ou `Motor/Sistema/AgentesRemotos.cs`, se for agente), com testes sintéticos e, quando possível, com a amostra real.
5. **Testar:** `testar.cmd` e, para limpeza de sistema, uma simulação inofensiva desfeita depois.
6. **Registrar:** CHANGELOG, documentação dos vírus e relatório do incidente, sem nomes de pessoas ou de máquinas.
7. **Publicar:** PR, merge e release, com a versão atualizada só no `AssemblyInfo.cs`.

---

## Fase 1 — Robustez do que já existe

O que já funciona precisa ser confiável antes de crescer.

| Item | Por quê | Pronto quando |
|---|---|---|
| **Rodar os testes com as amostras reais** a cada versão | Não rodaram na 3.4 nem na 3.5; mudanças no motor podem quebrar famílias antigas sem ninguém ver | `testar.cmd` com `amostras\` passa antes de cada release, e o resultado vai nas notas do release |
| **Nomes do Defender ↔ famílias** | O Defender chama o Synaptics de `Asruex` e `Floxif` em algumas máquinas; a opção [3] não recuperava esses arquivos | Feito nesta etapa (ver abaixo) |
| **Restaurar da quarentena do AntiSynaptics** ("desfazer") | Hoje as cópias `.vir` existem, mas não há comando para devolver um arquivo | Opção no menu que lista a quarentena e devolve o arquivo escolhido ao local original |
| **Ponto de restauração do Windows** antes de limpar | A limpeza mexe em registro, tarefas e serviços | A opção [2] cria um ponto de restauração (quando o Windows permitir) e registra no relatório |
| **Amostra real do InfraSync** | A detecção atual é só por indicadores desta campanha | Detecção estrutural que pega cópias com outro nome e outro servidor |

## Fase 2 — Mais famílias, conforme aparecerem

Só entram famílias **vistas em PCs atendidos** e que **guardam o original** (senão basta o antivírus).

| Candidata | Situação |
|---|---|
| ~~Asruex~~ / ~~Floxif~~ | Nos PCs atendidos, eram o próprio **Synaptics** com outro nome no Defender. Já tratado. Se aparecer um Asruex "de verdade" (que também infecta `.doc`/`.pdf`), reabrir |
| ~~Cloxer~~ | No caso atendido era um **falso positivo**: um dump do `ntdll.dll` do Windows 8.1 feito com o Scylla (x32dbg) numa máquina virtual. O código era idêntico ao original da Microsoft; a seção `.SCY` e o ponto de entrada novo são do Scylla. Um Cloxer real (trojan que clica em anúncios) não tem original e fica com o antivírus |
| **Sality, Ramnit, Expiro, Virut** | Vírus de arquivo clássicos e comuns em PCs antigos. Mais difíceis (alteram o código do programa). Implementar só se aparecerem, uma de cada vez |
| **Outros agentes de fraude** | Cada caso novo vira uma entrada em `AgentesRemotos.cs`. Priorizar parâmetros de linha de comando e pastas, que mudam menos que nomes |

## Fase 3 — Recuperação genérica

**"Programa dentro de programa":** quando um executável **sem assinatura** carrega outro executável inteiro, e o de dentro tem **assinatura válida de um fabricante**, o de dentro quase certamente é o original.

- Primeiro **só aponta**, no relatório: "original provável: AnyDesk, assinado por AnyDesk Software GmbH".
- Depois de validado em casos reais, **recupera com confirmação** do técnico.
- Cobre variantes e famílias novas sem esperar uma versão nova.

## Fase 4 — Convivência com outros antivírus

| Item | Detalhe |
|---|---|
| Ler a quarentena de outros antivírus | Avast/AVG, Kaspersky, ESET guardam o arquivo infectado em formatos próprios (alguns cifrados). Começar pelo que aparecer nos PCs atendidos; no mínimo, orientar "restaure nesta pasta e use o modo pasta" |
| Leitura bloqueada | Orientar uma exclusão **temporária e só do arquivo** quando o antivírus bloquear (`BLOQUEADO_ANTIVIRUS`) e removê-la no fim |
| Não ser confundido com vírus | Enviar cada release como "falso positivo" à Microsoft e aos fabricantes que os clientes usam |
| Comparativo | Com as amostras reais, testar em máquina virtual quais antivírus recuperam o original, e documentar |

## Fase 5 — Confiança e atualização

| Item | Detalhe |
|---|---|
| **Assinatura de código** | Certificado de assinatura (OV ou EV) para o `.exe` e os scripts: o SmartScreen e os antivírus passam a confiar, e o usuário confere a origem |
| **Indicadores atualizáveis** | Lista de indicadores (agentes de fraude, hashes) num arquivo **assinado**, baixado pela ferramenta. Uma campanha nova é coberta no mesmo dia, sem release |
| **Licença do projeto** | Definir a licença do repositório antes de parcerias ou distribuição ampla |

## Fase 6 — Uso por quem não é técnico

| Item | Detalhe |
|---|---|
| Interface gráfica | Janela simples com as mesmas opções do menu; o console continua para técnicos e linha de comando |
| Relatório em HTML | Resumo claro (o que foi encontrado, o que foi feito, o que fazer agora), além do CSV |
| Idiomas | Inglês e espanhol, se a ferramenta sair do círculo das empresas atendidas |
| Privacidade (LGPD) | Relatórios têm nomes de usuário e caminhos: documentar e oferecer a opção de anonimizar |

## Fase 7 — Vários PCs

- Rodar em todos os PCs da rede (por script ou pela ferramenta de gestão da empresa) e juntar os relatórios num lugar só.
- Resumo por PC: limpo, limpo depois da limpeza, precisa de atenção.

---

## Fora do escopo

- **Substituir o antivírus.** O AntiSynaptics trata famílias específicas e recupera originais; a proteção em tempo real continua com o Defender ou outro antivírus.
- **Executar arquivos suspeitos** (sandbox). A análise continua sendo só leitura de bytes.
- **Ativadores e keygens.** Arquivos protegidos (VMProtect etc.) não podem ser verificados por leitura; a ferramenta não os classifica como limpos.
