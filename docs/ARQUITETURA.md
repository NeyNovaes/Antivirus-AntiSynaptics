# Arquitetura do AntiSynaptics

## Princípios

1. **Recuperar, não apagar.** Cada família tem um método preciso para achar o original dentro do arquivo infectado. Só é apagado o que é exclusivamente do vírus.
2. **Verificar antes de substituir.** O original é recortado para um arquivo temporário e analisado de novo, até ficar limpo. Só então substitui o infectado, e uma cópia do infectado vai para a quarentena.
3. **Nunca executar o que é analisado.** O motor só lê bytes. Os `.zip` são processados só em memória.
4. **Uma família por arquivo.** Isso facilita adicionar novos vírus e unificar soluções.

## Fluxo

```
Program.Main
 ├─ AutoVerificacao()   a propria copia, o processo pai, o nome ._cache_ e a midia gravavel
 ├─ elevacao (UAC)
 └─ Executar()
     ├─ Fase 0  Contencao       pausa servicos que reabrem infectados; watchdog do Mofksys
     │                          (ACL deny -> finalizar -> takeown); agentes de fraude
     │                          bancaria (tarefas -> servicos -> processo -> arquivos ->
     │                          Programas e Recursos -> firewall)
     ├─ Fase 1  Processos       Classificar(exe) -> finaliza infectados e componentes
     ├─ Fase 2  Persistencia    Run/RunOnce, Winlogon, servicos, tarefas agendadas,
     │                          associacao dos .exe, Defender sabotado, VBAWarnings/AccessVBOM
     ├─ Fase 3  Componentes     pastas e arquivos proprios dos virus -> quarentena
     ├─ Fase 4  Arquivos        .exe/.scr -> Restaurar; planilhas -> RestaurarPlanilha;
     │                          .zip -> ProcessarZip; .rar -> ProcessarRar (lpk.dll);
     │                          lpk.dll/usp10.dll/hrl*.tmp; ._cache_; autorun.inf
     ├─ Fase 5  Defender        opcional: restaura, desinfeta e devolve
     ├─ ReligarServicos()       (finally) religa os servicos pausados que ficaram limpos
     └─ Finalizar               relatorio.csv + log.txt
```

## Motor

`Motor.Analisar(Stream)` lê o cabeçalho PE uma vez e pergunta a cada família, em ordem, se o arquivo é dela. Cada família devolve um `Resultado`:

| `TipoArquivo` | Significado | Ação |
|---|---|---|
| `Limpo` | Nenhuma família reconheceu | nenhuma |
| `Infectado` | Vírus + original recuperável em `OffsetOriginal`/`TamanhoOriginal` | `Desinfetar` |
| `Componente` | Arquivo só do vírus, sem original | quarentena |
| `Ignorado` | Não é PE ou houve erro de leitura | nenhuma |
| `BloqueadoAntivirus` | O antivírus impediu a leitura | registrar |

`Desinfetar` e `DesinfetarBytes` repetem *analisar → extrair* até o resultado ser `Limpo`. Assim, infecções em camadas e de famílias diferentes saem uma de cada vez. O resultado precisa ser `Limpo` no final; caso contrário, nada é substituído.

Ordem das famílias em `Motor.Familias`: Neshta, Mofksys, Synaptics V2, Synaptics, Nitol.

### Como cada família localiza o original

**Synaptics** ([Familias/Synaptics.cs](../src/AntiSynaptics/Motor/Familias/Synaptics.cs))
- **Identificação:** recursos RCDATA `EXERESX` junto com `EXEVSNX`, `XLSM` ou `KBHKS`.
- **Original:** é o próprio recurso `EXERESX`. Offset e tamanho vêm da tabela de recursos.
- **Se o recurso estiver vazio ou não for um PE:** o arquivo é o `Synaptics.exe`, classificado como `Componente`.

**Mofksys** ([Familias/Mofksys.cs](../src/AntiSynaptics/Motor/Familias/Mofksys.cs))
- **Identificação:** o primeiro PE importa `MSVBVM60.DLL` e contém `TJprojMain` (UTF-16) nas informações de versão.
- **Original:** o primeiro cabeçalho MZ/PE válido depois das seções do stub.
- **Tamanho, por ordem de preferência:**
  1. trailer do vírus (`uint32` com o tamanho, nos últimos bytes);
  2. fim da tabela de certificados (assinatura digital);
  3. tudo até o fim do arquivo, sinalizado no relatório.

**Synaptics V2** ([Familias/SynapticsV2.cs](../src/AntiSynaptics/Motor/Familias/SynapticsV2.cs))
- **Identificação:** seção `.EBSS` (ou outro nome fora do padrão) que, decifrada com o `rand()` do MSVC (semente = tamanho virtual ou em disco da seção), começa com um cabeçalho zlib e se descomprime.
- **Original:** o V1 dentro do resultado: `c = [0x124]` bytes a partir de `0x128 + [0x100] + [0x120]` (alternativa: o stub Delphi `MZP`). Como não é um trecho contínuo, `Extrair` remonta (`RemontarSynapticsV2`). O V1 sai na camada seguinte.

**Nitol** ([Familias/Nitol.cs](../src/AntiSynaptics/Motor/Familias/Nitol.cs))
- Só `Componente`: o Nitol não infecta programas. Só são analisados arquivos de até 256 KB (as amostras têm 47 KB e 39 KB).
- **`lpk.dll` falso:** DLL com `LpkInitialize` e `LpkTabbedTextOut`, comandos do WinRAR em UTF-16 e dois stubs DOS (carga embutida).
- **Robô / serviço:** pelo menos 2 de: comandos do WinRAR, "Transaction Coordinator Service" + `StartServiceCtrlDispatcherA`, a requisição DDoS.

### Agentes de acesso remoto (fraude bancária)

[Sistema/AgentesRemotos.cs](../src/AntiSynaptics/Motor/Sistema/AgentesRemotos.cs) não é uma família de vírus: não há original para recuperar. Cada `AgenteRemoto` lista os indicadores da campanha (nome do executável e do instalador, pastas em `%ProgramData%`, nome das tarefas, parâmetros de linha de comando, nome em "Programas e Recursos", SHA-256 e servidores). Para incluir outro agente, acrescente uma entrada em `AgentesRemotos` e os testes em `TestesSinteticos.cs`. Prefira parâmetros de linha de comando e pastas a nomes de arquivo, que mudam a cada vítima.

## Como adicionar uma nova família

1. **Crie `Motor/Familias/NovaFamilia.cs`** como `public static partial class Motor`, com uma função:
   ```csharp
   static Resultado AnalisarNovaFamilia(Stream st, byte[] cabecalho, int n, Pe pe, long tamanho)
   ```
   Ela deve:
   - devolver `null` se o arquivo não for da família;
   - preencher `Familia`, `Tipo`, `OffsetOriginal` e `TamanhoOriginal` se for.

   Use `LerPe`, `LerRcdata`, `RvaParaOffset` e `IndexOf`, que ficam em `Formatos/FormatoPe.cs`.
2. **Registre a família em `Motor.Analisar`** (`Motor/Motor.cs`). Coloque as detecções mais específicas primeiro.
3. **Se o vírus tem arquivos, pastas ou entradas de registro próprios**, inclua-os:
   - em `Classificacao.cs` (`LocalSuspeito`);
   - em `Program.cs` (`PastasSynaptics` / `NomesAmeacasDefender`);
   - em `Fases/2-Persistencia.cs`.
4. **Adicione testes** em `tests/AntiSynaptics.Tests/Testes.cs`. Coloque a amostra em `amostras/` e documente o SHA-256 em `amostras/README.md`. Teste no mínimo:
   - detecção da amostra;
   - recuperação com o hash do original;
   - o caso "somente vírus" (`Componente`);
   - camadas combinadas com as outras famílias.
5. **Documente** a família em `docs/Documentacao-Virus.html`, no README e no `CHANGELOG.md`.

## Decisões de projeto

- **.NET Framework 4.x + C# 5:** compila com o `csc.exe` que já vem no Windows e roda sem instalação em qualquer Windows 7 a 11.
- **Console:** é o mais simples para operar a partir de um pendrive e funciona também por linha de comando. O relatório em CSV abre direto no Excel.
- **Sem lista de hashes:** a detecção é estrutural (como o vírus monta o arquivo). Por isso funciona com qualquer programa infectado, não só com as amostras conhecidas.
- **Elevação depois da autoverificação:** o manifesto usa `asInvoker`. A ferramenta primeiro confere a si mesma e só depois pede permissão de administrador.
