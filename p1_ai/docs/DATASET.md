# P1 dataset

Built by `python scripts/build_dataset.py` (deterministic, seed 13). Statistics
and SHA-256 of every output file: `data/processed/dataset_card.json`.

## Sources (all real or explicitly synthetic — no invented source)

| Source | Type | License / terms | Used for |
|---|---|---|---|
| MITRE ATT&CK v20.1 STIX 2.1 (enterprise, mobile, ics) — `github.com/mitre-attack/attack-stix-data` | real: procedure examples = MITRE's summaries of cited public CTI reports | ATT&CK Terms of Use (royalty-free, reproduction with MITRE copyright notice) — `data/raw/mitre/LICENSE.txt` | classification corpus (train/val/test), MITRE knowledge base, MITRE sentence model, MITRE in-domain evaluation |
| CISA Cybersecurity Advisories (142 advisories AA20-010A … AA26-293A) + author-published STIX files | real full-length CTI reports | U.S. Government works (public domain, 17 U.S.C. §105) | **external test only**: classification (94 labelled), IOC extraction (77 with STIX), MITRE mapping (102 with cited techniques) |
| Hand-written IOC cases (25) | **synthetic**, `is_synthetic=true` | — | IOC unit/edge-case evaluation |

Raw files are not committed (size); `scripts/download_attack.py` and
`scripts/fetch_cisa_advisories.py` re-create them (CISA page/STIX SHA-256 are
stored in each record's provenance).

## Record format (JSONL)

```json
{
  "report_id": "attack-S0446-ransomware-00",
  "report_text": "...",
  "threat_category": "ransomware",
  "extracted_iocs": [{"type": "domain", "value": "...", "annotation": "silver_extractor"}],
  "mitre_techniques": ["T1486", "T1490"],
  "source": "MITRE ATT&CK v20.1 procedure examples (enterprise)",
  "source_type": "attack_procedures",
  "provenance": {"entity_attack_id": "S0446", "relationship_ids": ["relationship--..."],
                 "cited_reports": ["..."], "label_rule": "first_sentence_says_ransomware"},
  "collection_date": "2026-12-15",
  "annotation_status": "silver_rule_description",
  "is_synthetic": false,
  "group_id": "grp-1a2b3c4d5e",
  "split": "train"
}
```

## Construction of the ATT&CK classification corpus

Categories are those of the project README: phishing, ransomware, malware,
vulnerability_exploitation.

1. **Labels**
   * phishing / vulnerability_exploitation: sentences that MITRE itself mapped to the
     phishing techniques (T1566, T1598, T1534, T1660) or exploitation techniques
     (T1190, T1203, T1068, T1210, T1211, T1212 and mobile/ICS equivalents);
   * ransomware: software whose ATT&CK description says so in its first sentence;
   * malware: every other ATT&CK object of type `malware`;
   * 9 reviewed decisions in `data/annotations/entity_label_overrides.csv`; software
     mentioning ransomware only later in its description, and dual-use tools, are excluded.
   Every software decision is in `data/processed/entity_labels_audit.csv`.
2. **Documents**: excerpts of 1-4 procedure sentences (1,302 after removing exact
   duplicates). A ransomware excerpt contains at least one impact sentence. The
   subject's name is replaced by the same words ("the threat") in every category, and
   phishing/exploitation sentences are never used in the two software classes.
   **Definition texts** (283 official ATT&CK descriptions) are added to the training
   split only: procedure sentences rarely *name* the subject, whereas report titles do.

| Split | phishing | ransomware | malware | vulnerability_exploitation | total |
|---|---|---|---|---|---|
| train (incl. 283 definitions) | 203 | 122 | 692 | 174 | 1191 |
| val | 33 | 19 | 117 | 28 | 197 |
| test | 33 | 19 | 117 | 28 | 197 |
| CISA dev (AA20-AA22) | 4 | 14 | 10 | 26 | 54 |
| CISA test (AA23+) | 2 | 23 | 4 | 11 | 40 |

3. **Leakage prevention**
   * union-find **groups**: an entity, its name-stem variants (e.g. LockBit 2.0 /
     LockBit 3.0), its shared aliases, malware used by exactly one group, and
     any cross-entity near-duplicate document (TF-IDF 1–3-gram cosine ≥ 0.8) are
     in the same group;
   * whole groups are assigned to train / val / test (70/15/15, stratified greedily per category);
   * procedure examples that **cite a CISA advisory of the external test set**
     are removed (330 sentences), so external results are not inflated;
   * checks (dataset card): 0 entity and 0 group overlap between splits, 0 test
     document with cosine ≥ 0.8 to any training document.

## CISA external set

* text = `<main>` content of the advisory page, header and footer removed
  (the footer lists *other* advisories' titles — a label leak);
* `report_text_masked`: technique IDs and the official names of the gold
  techniques adjacent to them removed (implicit-mapping evaluation);
* `cisa_dev` = AA20–AA22 (allowed for design decisions), `cisa_test` = AA23+
  (reported only).

## Known limitations

* Labels are derived from ATT&CK (MITRE's mapping and descriptions), not from
  human annotation of the excerpts; the human review protocol in `ANNOTATION_GUIDE.md` is still to do.
* ATT&CK documents are concatenations of short procedure sentences, stylistically
  different from full reports (hence the CISA external test).
* 48 of the 142 advisories are excluded from classification (actor profiles, overviews, two equal subjects).
* CISA advisories are skewed to ransomware and vulnerabilities; phishing (6) and malware (14) are rare.
* CISA STIX files are sometimes incomplete: an indicator present in the text
  but absent from STIX is counted as a false positive (precision is a lower bound).
