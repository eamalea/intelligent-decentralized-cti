# P1 architecture

```
                        ┌───────────────────────── cti_ai.api.CTIAnalyzer.analyze(text, report_id) ─────────────────────────┐
 raw report ──► security.sanitize_report_text ──► (1) ioc.IOCExtractor ──► (4) ioc.enrichment ─┐                            │
 (data only)    size limit, invisible/control       regex (defang-tolerant, offsets)            │                            │
                chars, injection flags               → validation/normalisation                  │                            │
                                                      → context analysis + confidence            ├──► schemas.AnalysisResult ─┼─► JSON
                                                      → dedup + inconsistencies                   │    (Pydantic validation)   │
                ──► (2) classification.EnsembleClassifier (selected_classifier.json) ────────────┤                            │
                     LongDocumentAdapter → member models → fusion → abstention ("uncertain")      │                            │
                ──► (3) mitre.MitreMapper (explicit IDs, expert rules, names, ML, similarity) ────┤                            │
                ──► (5) explain (linear contributions, sentence occlusion) ───────────────────────┘                            │
                └────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Sub-systems (all independent, testable, documented)

| Sub-system | Module | Training vs inference | Tests |
|---|---|---|---|
| CTI data ingestion | `scripts/fetch_cisa_advisories.py`, `scripts/download_attack.py`, `cti_ai/mitre/knowledge_base.py`, `security.safe_read_text_file` | offline | `test_security_preprocessing.py` |
| Text preprocessing & cleaning | `cti_ai/preprocessing/text_cleaning.py` (same function in training and inference) | shared | idem |
| IOC extraction / validation / normalisation / dedup | `cti_ai/ioc/{patterns,validators,extractor}.py` | rule-based, no training | `test_ioc_extraction.py` |
| Threat classification (ML) | `classification/ml_models.py` | `scripts/train_ml.py` → `models/ml/*.joblib` | `test_classification.py` |
| Deep-learning inference | `classification/dl_models.py`, `classification/transformer.py` | `scripts/train_dl.py`, `scripts/train_transformer.py` | idem |
| Fusion / confidence scoring | `classification/ensemble.py`, `classification/adapters.py`, `evaluation/metrics.py` (abstention) | `scripts/train_ensemble.py` → `models/selected_classifier.json` | idem |
| MITRE ATT&CK mapping | `mitre/{knowledge_base,rules,mapper}.py` | `scripts/train_mitre.py` → `models/mitre/` | `test_mitre.py` |
| Explainability | `explain/explainers.py` | inference only | `test_dataset_explain.py` |
| IOC contextual enrichment | `ioc/enrichment.py` | inference only, **offline** | `test_api_integration.py` |
| Evaluation & monitoring | `evaluation/*`, `scripts/run_benchmark.py`, logs (`CTI_AI_LOG_LEVEL`) | offline | — |
| Integration | `api.py`, `schemas.py`, `fastapi_adapter.py` | — | `test_api_integration.py` |

## Key design decisions

* **Contracts first.** `schemas.AnalysisResult` (Pydantic) is the single source of the output format; the JSON Schema is exported for P2/P4.
* **Separation training / inference.** Training scripts write versioned artefacts + metadata (hyper-parameters, data hashes, metrics); inference only loads them, after SHA-256 verification against `models/MANIFEST.sha256.json` (pickle files are never loaded from elsewhere).
* **No forced decision.** The classifier returns `uncertain` below validation-tuned confidence/margin thresholds; MITRE suggestions are `suggested` unless corroborated; suspected false-positive IOCs are kept but flagged.
* **Long reports.** The category is the report's main subject, stated in its title and summary: classification uses the first 1,200 characters (length chosen on `cisa_dev`), in averaged sentence-aligned windows; IOC extraction and MITRE mapping run on the full (size-bounded) text.
* **Security.** Report content is data only (no LLM, no shell, no network, no eval). Inputs are size-limited and sanitised; suspicious content is flagged for consumers.

## IOC engine details

Base confidence: sha256 0.95, md5 0.90, url 0.85, ipv4 0.80, domain 0.70.
Bonuses: defanged +0.15, IOC cue words around (C2, payload, malicious…) +0.05, hash label matching length +0.05.
Penalties (examples): documentation/loopback/private IP −0.6, version-like −0.5, public DNS resolver −0.45,
file-name-like domain −0.4 (not applied when defanged), common benign/reference domain −0.45, government domain −0.4,
webmail provider −0.4, code identifier −0.45, live (non-defanged) URL/domain in a report that defangs its IOCs −0.3,
scheme-less URL −0.15, low-entropy hash −0.7. `suspected_false_positive = confidence < 0.5` (configurable).
The weights are a transparent additive model tuned on synthetic cases and `cisa_dev` only.

## MITRE fusion

`confidence = 1 − Π_s (1 − w_s · best_score_s)` over evidence sources s
(explicit ID 0.99, high-precision rule 0.80, medium rule 0.60, official name 0.55,
sentence-model probability, description similarity × 0.6).
`confirmed` = explicit ID, or expert rule corroborated by an independent source;
everything else is `suggested`.
