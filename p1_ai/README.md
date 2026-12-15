# P1 — IA, NLP & MITRE ATT&CK (`cti_ai`)

Part P1 of *Intelligent Decentralized Cyber Threat Intelligence*. Turns a CTI
report into structured, explained results:

* **typed, normalised IOCs** (IPv4, domains, URLs, MD5, SHA-256) with offsets,
  context, confidence, false-positive flags, inconsistencies, provenance and
  offline contextual enrichment;
* a **threat category** among `phishing`, `ransomware`, `malware`,
  `vulnerability_exploitation` — the project taxonomy (definitions in `cti_ai/labels.py`, `docs/ANNOTATION_GUIDE.md`)
  with calibrated probabilities — or `uncertain` when evidence is insufficient;
* **MITRE ATT&CK v20.1 suggestions** with evidence sentences, justification
  and a `confirmed` / `suggested` status;
* **explanations** (exact linear contributions, sentence-occlusion passages).

P1 does not implement MISP (P2), blockchain (P3) or the global API/UI (P4); it
exposes a stable Python function and an optional FastAPI router for P4.

## Quick start (Windows PowerShell, from the repository root)

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
.venv\Scripts\python -m pip install -r p1_ai\requirements.txt
cd p1_ai
..\.venv\Scripts\python scripts\download_attack.py            # ATT&CK 20.1 (add --securebert for DL init/fine-tuning)
..\.venv\Scripts\python scripts\fetch_cisa_advisories.py      # CISA external test set
..\.venv\Scripts\python scripts\build_dataset.py
..\.venv\Scripts\python scripts\train_ml.py
..\.venv\Scripts\python scripts\train_dl.py                   # optional (CPU: 1-2 h)
..\.venv\Scripts\python scripts\train_transformer.py          # optional, SecureBERT fine-tuning (CPU: ~40 min)
..\.venv\Scripts\python scripts\train_mitre.py
..\.venv\Scripts\python scripts\train_ensemble.py             # selects the production classifier
..\.venv\Scripts\python scripts\run_benchmark.py              # -> reports/BENCHMARK.md
..\.venv\Scripts\python -m pytest -q tests
```

Analyse a report:

```powershell
..\.venv\Scripts\python scripts\analyze.py path\to\report.txt --report-id rep-001
```

```python
from cti_ai import analyze_report
result = analyze_report(text, report_id="rep-001")   # JSON-serialisable dict
```

See `docs/INTEGRATION.md` for the contract, FastAPI router and MISP mapping hints.

After a plain `git clone`, the classifier and IOC engine work immediately. The ATT&CK
sentence model (217 MB) is not in Git: without it the MITRE mapping falls back to
rules, names and similarity (a warning is logged). Rebuild it once with:

```powershell
..\.venv\Scripts\python scripts\train_mitre.py --skip-eval
```

## Layout

```
p1_ai/
  cti_ai/            library (api, schemas, security, ioc/, classification/, mitre/, explain/, evaluation/, data/)
  cti_ai/schemas/    exported JSON Schemas (request / result)
  scripts/           data collection, dataset build, training, selection, benchmark, CLI
  data/annotations/  human-readable label decisions (overrides, CISA labels, advisory ids)
  data/processed/    corpus, ATT&CK index, dataset card, label audit
  data/splits/       train / val / test, CISA external set, synthetic IOC cases
  models/            serialized models + SHA-256 manifest + selected_classifier.json
  reports/           every experiment's metrics, curves and BENCHMARK.md
  docs/              AUDIT, ARCHITECTURE, DATASET, ANNOTATION_GUIDE, INTEGRATION
  tests/             unit + integration tests
```

## Results (measured — full tables in `reports/BENCHMARK.md`)

**IOC extraction** (gold = author-published CISA STIX indicators present in the text; the extractor was never tuned on `cisa_test` = AA23+):

| Set | P | R | F1 |
|---|---|---|---|
| synthetic edge cases (25) | 1.000 | 1.000 | 1.000 |
| CISA dev (32 advisories, used for error analysis) | 0.929 | 0.999 | 0.963 |
| **CISA test (45 advisories)** | **0.895** | **0.975** | **0.933** |

**Classification** (test = 197 excerpts from unseen ATT&CK groups; CISA test = 40 real full-length advisories):

| Model | val macro-F1 | test macro-F1 | test acc | CISA-test macro-F1 | CISA-test acc |
|---|---|---|---|---|---|
| **SecureBERT, fine-tuned (best model, 1 seed)** | **0.985** | **0.965** | **0.970** | **0.900** | **0.950** |
| **TF-IDF + Logistic Regression (production)** | **0.950** | **0.949** | **0.959** | **0.733** | **0.900** |
| TF-IDF + Linear SVM | 0.932 | 0.939 | 0.954 | 0.780 | 0.925 |
| TF-IDF + LightGBM | 0.927 | 0.942 | 0.954 | 0.871 | 0.925 |
| TF-IDF + Random Forest | 0.905 | 0.904 | 0.929 | 0.760 | 0.850 |
| BiLSTM + attention, random embeddings (3 seeds) | 0.922 ± 0.015 | 0.861 ± 0.037 | 0.897 | 0.610 ± 0.045 | 0.758 |
| BiLSTM + attention, SecureBERT embeddings (3 seeds) | 0.948 ± 0.003 | 0.958 ± 0.008 | 0.964 | 0.720 ± 0.081 | 0.875 |
| TextCNN, random embeddings (3 seeds) | 0.935 ± 0.007 | 0.913 ± 0.016 | 0.929 | 0.706 ± 0.060 | 0.767 |
| TextCNN, SecureBERT embeddings (3 seeds) | 0.954 ± 0.005 | 0.944 ± 0.008 | 0.951 | 0.727 ± 0.031 | 0.850 |
| Best fusion: weighted (SecureBERT + TextCNN + LogReg) | 0.985 (CV) | 0.965 | 0.970 | 0.900 | 0.950 |

**Choice of the production model.** Fine-tuned SecureBERT is the best model on
validation and on both test sets, and no fusion improves on it. Its weights
(502 MB) exceed GitHub's 100 MB file limit and it is far slower (44 ms per excerpt
against 0.4 ms), so production is restricted to models versioned in Git: Logistic
Regression is the best of those on validation. On a machine where SecureBERT has been
trained, `python scripts/train_ensemble.py --allow-large-models` makes it the
production model.

With abstention (`uncertain`), the production model answers 85 % of the test excerpts (accuracy 0.982)
and 31 of the 40 CISA test advisories (all 31 correct).

**MITRE ATT&CK mapping** (hybrid):

| Set | P@5 | R@10 | MRR |
|---|---|---|---|
| ATT&CK test excerpts (1-4 sentences, few gold techniques each) | 0.254 | 0.670 | 0.774 |
| CISA test, technique IDs and table names masked | 0.611 | 0.250 | 0.718 |
| same, rules only | 0.445 | 0.176 | 0.652 |
| CISA test, unmasked (authors' IDs visible) | 0.992 | 0.529 | 1.000 |

**Performance** (CPU): 0.17 s for a short report, 0.47 s median for a CISA advisory,
about 510 MB RSS. **Explanation check**: removing the passage ranked first lowers the
predicted probability by 0.138 on average, against 0.066 for a random passage; the
top passage wins in 60 % of 80 documents, so passage explanations are indicative only.

## Limitations (honest status)

* **`cisa_test` is not fully blind for classification.** A first version scored 15 %
  accuracy there. Seeing that failure prompted two changes (definition texts in
  training, classifying the beginning of long reports); both were designed and tuned
  on `cisa_dev`, but the trigger came from `cisa_test`.
* **Small external classes.** `cisa_test` has 2 phishing and 4 malware advisories
  (Logistic Regression finds 1 of 2 and 2 of 4): its macro-F1 moves by several points
  per document. `cisa_dev` has 4 phishing advisories.
* **In-domain scores are optimistic.** ATT&CK excerpts are homogeneous: phishing and
  exploitation excerpts contain only that behaviour. Real reports mix subjects.
* **Mixed reports are often `uncertain`**, including the synthetic demo in `examples/`
  (phishing, then malware, then ransomware).
* **Labels without human validation.** phishing / exploitation follow MITRE's mapping,
  ransomware / malware follow ATT&CK software descriptions; the 94 CISA labels were
  assigned by the developer. Protocol: `docs/ANNOTATION_GUIDE.md`.
* **SecureBERT was fine-tuned with a single seed**; the differences between the top
  models amount to a few of 197 test excerpts and 1-3 of 40 advisories.
* **MITRE recall on real reports is low** (R@10 = 0.25 masked): suggestions must be
  validated by an analyst.
* **IOC precision is a lower bound**: indicators missing from CISA's STIX files count
  as false positives.
