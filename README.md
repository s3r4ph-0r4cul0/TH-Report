# TH-Report v2 — Coletor e Triagem de Threat Intel (Foco em C2)

Monitor e pipeline de coleta **multi-fonte** de relatórios de Threat Intelligence (**Google Cloud TI / Mandiant**, **Microsoft Threat Intelligence** e relatórios locais) voltado para o estudo da arquitetura de **Command & Control (C2)** (2025–2027).

## O que mudou na v2 (Python 3)

1. **Coleta Multi-Fonte + Backfill Histórico (2025 → hoje):**
   - `monitor`: consome os feeds RSS do **Google TI** e da **Microsoft TI** a cada 4h no GitHub Actions (`--source all|google|microsoft`).
   - `backfill`: descobre relatórios históricos desde `2025-01-01` via sitemap quinzenal do Google Cloud Blog **+** WordPress REST API oficial da Microsoft TI (`topic=3687`, com conteúdo limpo sem sidebar).
   - `ingest-local`: ingere PDFs, HTMLs e TXTs baixados manualmente.
2. **Filtro Inteligente de C2 por Pontuação (Score):**
   - Combina **termos C2** (`command and control`, `C&C`, `beacon`, `callback`, `implant`, `redirector`, `staging server`, `teamserver`), **frameworks** (`Cobalt Strike`, `Sliver`, `Havoc`, `Brute Ratel`, `Mythic`, `AdaptixC2`, etc.), **MITRE ATT&CK TA0011** (`T1071`, `T1573`, `T1102`, `T1090`, `T1095`, `T1572`, etc.) e **protocolos**.
   - Pontua por peso + diversidade + densidade e extrai trechos (com número de página em PDFs).
3. **Download + Deduplicação por SHA-256:**
   - Salva HTML/PDF original em `data/raw/` (local / Artifact no GitHub Actions) e texto limpo em `data/extracted/` (versionado).
4. **Extração e Defanging de IOCs:**
   - Usa `ioc-finder` (com fallback regex) para IPs públicos, domínios, URLs e hashes — todos salvos **defanged** (`hxxp://`, `1[.]2[.]3[.]4`) em tabela separada.
5. **SQLite Unificado (`data/th_report.db`):**
   - Tabelas `reports`, `c2_mentions` e `iocs` — consumidas diretamente pelo projeto de Machine Learning (`c2-intel-ml`).
6. **Alerta WhatsApp Enriquecido (CallMeBot):**
   - Envia título, data, Threat Actors, Score C2, Frameworks, técnicas ATT&CK, até 3 trechos de evidência e o link.

---

## Instalação Local

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e . --no-deps
cp .env.example .env
```

---

## Comandos Principais

```bash
# Monitor contínuo (testando sem enviar WhatsApp)
th-report monitor --dry-run

# Monitor contínuo com envio real
th-report monitor

# Coleta histórica desde janeiro de 2025 (sem spammar WhatsApp)
th-report backfill --since 2025-01-01 --limit 200

# Ingerir PDFs ou HTMLs baixados manualmente
th-report ingest-local ./meus-pdfs/

# Estatísticas e Top 10 relatórios por Score C2
th-report stats
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```
