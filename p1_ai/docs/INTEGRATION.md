# Integrating P1 (for P2, P3 and P4)

## Python (any module)

```python
import sys; sys.path.insert(0, "p1_ai")           # or: pip install -e p1_ai
from cti_ai import analyze_report, CTIAnalyzer

result = analyze_report(report_text, report_id="rep-2026-0001", source="upload.txt")

analyzer = CTIAnalyzer()                           # keep one instance (models stay in memory)
result = analyzer.analyze(report_text, report_id="rep-2026-0001",
                          include_explanations=True, include_suspected_false_positives=False, mitre_top_k=10)
```

Errors: `cti_ai.security.InvalidInputError` (empty / non-string / invalid `report_id`) and
`cti_ai.api.ModelNotAvailableError` (trained artefacts missing). P1 never returns an
invented category.

## FastAPI (P4 owns the application)

```python
from fastapi import FastAPI
from cti_ai.fastapi_adapter import create_router
app = FastAPI()
app.include_router(create_router(), prefix="/p1")   # POST /p1/analyze, GET /p1/health
```
Request body = `cti_ai/schemas/analyze_request.schema.json`; response = `analysis_result.schema.json`.
422 for invalid input, 503 when models are missing.

## Output contract (schema_version 1.0)

| Field | Type | Notes |
|---|---|---|
| `report_id` | str | caller's id, or `sha256-<16 hex>` of the sanitised text |
| `predicted_category` | `phishing` \| `ransomware` \| `malware` \| `vulnerability_exploitation` \| `uncertain` | `uncertain` when confidence/margin below thresholds |
| `category_probabilities` | {category: float} | calibrated, sum to 1 |
| `classification_confidence` | float | max probability |
| `classification` | object | top_category, margin, entropy, member predictions, disagreement, fusion method |
| `extracted_iocs[]` | object | `type`, `value` (normalised), `raw`, offsets, `context`, `confidence`, `suspected_false_positive` + reasons, `flags`, `attributes`, `occurrences`, `provenance`, `enrichment` (roles, related techniques) |
| `ioc_inconsistencies[]`, `ioc_clusters[]` | object | report-level checks and groupings |
| `mitre_suggestions[]` | object | `technique_id`, `technique_name`, `tactics`, `description`, `url`, `confidence`, `status` (`confirmed`/`suggested`), `evidence[]` (sentence, offsets, source), `justification`, `mitre_source` (ATT&CK version) |
| `explanations` | object | classification explanation (exact linear contributions / sentence occlusion), category definition |
| `model_metadata` | object | versions of extractor, classifier, ATT&CK |
| `analysis_metadata` | object | timestamp, latency, input size, truncation, `security_flags`, `input_sha256`, warnings |

### Mapping hints for P2 (MISP) — proposal, P2 decides

| P1 field | MISP |
|---|---|
| `ipv4` / `domain` / `url` / `md5` / `sha256` | attribute types `ip-dst` (or `ip-src` when role = scanning source), `domain`, `url`, `md5`, `sha256` |
| `suspected_false_positive=true` | do not create, or create with `to_ids=false` |
| `mitre_suggestions[].technique_id` | galaxy tag `misp-galaxy:mitre-attack-pattern="<name> - <id>"`; add `status` as a local tag |
| `predicted_category` | tag e.g. `cti-p1:category="ransomware"` |
| `report_id`, `analysis_metadata.input_sha256` | event info / provenance attributes |

Implemented in `backend/misp/mapping.py` (see `docs/ARCHITECTURE.md` at the repository root).

### For P3

P1 does not hash reports for the blockchain. `analysis_metadata.input_sha256` is
the SHA-256 of the *sanitised text P1 analysed*; the canonical representation
to anchor on-chain is defined by P3/P4 (`backend/blockchain/canonical.py`).
