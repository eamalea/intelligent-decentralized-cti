# Phase 0 — Audit of the existing repository (before any modification)

Date: 2026-11-19. Repository: `intelligent-decentralized-cti` (remote `origin` → `github.com/eamalea/intelligent-decentralized-cti`, branch `main`, 1 commit `c6f105f Initial commit`).

## 1. Content found

| Path | Content | Assessment |
|---|---|---|
| `README.md` | one line: `# intelligent-decentralized-cti` | placeholder |
| `.gitignore` | standard GitHub Python template (ignores `.env`, `.venv`, `__pycache__`, `*.log`, `lib/`, ...) | correct, kept unchanged except P1 additions in `p1_ai/.gitignore` |
| (outside the repo) `Repartition_Travaux_Projet_CTI_2I2AY.pdf` | work breakdown P1–P4 | used as the specification of P1 |

There is **no source code, no dataset, no notebook, no model, no test and no
dependency file** in the repository. Consequently:

* no existing AI/NLP feature to reuse or fix, no bug, no duplicate;
* **no existing data contract** with P2 (MISP), P3 (blockchain) or P4 (FastAPI/Streamlit);
* no technology choice imposed except what the work breakdown states
  (Python, FastAPI and Streamlit for P4, PyMISP for P2, Hardhat/Solidity/Web3.py for P3).

## 2. Requirements extracted from the work breakdown (P1)

| Requirement (PDF) | Deliverable in this work |
|---|---|
| Sourced, annotated corpus (category, IOC, provenance) with leakage-free partitions | `data/processed/corpus_attack.jsonl`, `data/splits/*`, `docs/DATASET.md`, `docs/ANNOTATION_GUIDE.md` |
| Extract IPv4, domains, URLs, MD5, SHA-256; validate formats | `cti_ai/ioc/` + `tests/test_ioc_extraction.py` |
| Normalise, de-duplicate per report, flag inconsistencies | `cti_ai/ioc/extractor.py` (`_deduplicate`, `_inconsistencies`) |
| TF-IDF + logistic regression on 4 categories, handle low scores | `cti_ai/classification/ml_models.py`, abstention (`uncertain`) |
| Evaluate classification and extraction (P, R, F1, confusion matrix), document limits | `scripts/run_benchmark.py` → `reports/BENCHMARK.md` |
| MITRE ATT&CK suggestions by rules/keywords with textual justification | `cti_ai/mitre/` (rules + additional evidence sources) |
| Function callable from FastAPI returning category, typed IOCs, techniques, justifications | `cti_ai.api.analyze_report`, `cti_ai.fastapi_adapter.create_router` |
| Interface P1 → P4: report_id, category, probabilities, normalised IOCs, techniques, justifications | `cti_ai/schemas.py` + exported JSON Schema |

## 3. Decisions taken because nothing existed

* P1 lives in its own folder `p1_ai/` (package `cti_ai`) so that P2/P3/P4 can
  add `p2_misp/`, `p3_blockchain/`, `p4_app/` without conflicts. Nothing outside
  `p1_ai/` is modified.
* The output contract (`AnalysisResult`, schema version 1.0) is **proposed** by
  P1 and must be validated with P4 (rule of the work breakdown: contracts are
  agreed together). `report_id` accepts P4/P2 identifiers (`[A-Za-z0-9._:-]`);
  when absent P1 derives `sha256-<16 hex>` from the text — this is *not* the
  canonical hash of P3, which remains P3/P4's responsibility.
* No secret is needed by P1 (`.env.example` only lists optional paths/thresholds).
