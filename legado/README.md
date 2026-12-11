# Legado

`python/` guarda a primeira versão do AntiSynaptics, escrita em Python (26–27/11/2026), feita em paralelo à versão em C# deste repositório.

**Ela foi substituída pela versão em C# a partir da 3.4.0.** Tudo o que só ela tinha foi portado (veja o [CHANGELOG](../CHANGELOG.md)):

| Recurso da versão em Python | Onde está agora |
|---|---|
| Synaptics V2 (crypter `.EBSS`) | `src/AntiSynaptics/Motor/Familias/SynapticsV2.cs` |
| Nitol (`lpk.dll`, `hrl*.tmp`, serviço falso, `.zip`/`.rar`) | `Motor/Familias/Nitol.cs`, `Motor/Formatos/Zip.cs`, `Fases/Rar.cs`, `Fases/0-Contencao.cs` |
| Watchdog do Mofksys, serviços, Defender sabotado, serviços que reabrem vírus | `Fases/0-Contencao.cs` |
| `.xls` e marcas extras da macro, `AccessVBOM` | `Motor/Formatos/Planilhas.cs`, `Fases/2-Persistencia.cs` |
| Documentação (Nitol, V2, diagramas) | `docs/Documentacao-Virus.html`, `docs/RELATORIO-INCIDENTE.md` |

Fica aqui apenas como referência. O `AntiSynaptics.exe` dela não é versionado (o `.gitignore` ignora `*.exe`).
