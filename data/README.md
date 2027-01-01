# Corpus annoté

80 rapports, 20 par catégorie, au format du cahier des charges. Fichiers produits par `python scripts/build_corpus.py`
(déterministe) à partir du corpus sourcé de `p1_ai/data/`.

| Fichier | Contenu |
|---|---|
| `annotated/reports.jsonl` | Rapports, catégorie, techniques, provenance, date de collecte, statut d'annotation |
| `annotated/iocs.csv` | IOC de référence, **publiés par la CISA** et présents dans le texte |
| `annotated/relations.csv` | Paires de rapports liées ou non, avec la preuve |
| `splits/` | `train` (44), `validation` (16), `test` (20) |
| `demo/` | Trois rapports **synthétiques** pour la démonstration, jamais utilisés pour l'entraînement ou l'évaluation |

## Sources

| Source | Rapports | Conditions |
|---|---|---|
| MITRE ATT&CK v20.1, exemples de procédures | 60 | Reproduction autorisée avec mention de MITRE : `p1_ai/data/raw/mitre/LICENSE.txt` |
| Avis de cybersécurité CISA | 20 | Domaine public (administration américaine) |

URLhaus et MalwareBazaar, cités dans le cahier des charges, ne sont pas utilisés : les IOC publiés dans les avis CISA ont
l'avantage d'être liés à un texte, ce qui permet d'évaluer l'extraction.

## Lien avec l'entraînement

Le modèle versionné est entraîné sur le corpus complet de `p1_ai/data/splits/` (1 191 textes d'entraînement, 197 de validation,
197 de test, 94 avis CISA étiquetés). Les 80 rapports en sont un extrait lisible : chacun garde sa partition d'origine et les avis CISA, jamais
utilisés pour l'entraînement, sont tous dans `test`. Aucune campagne n'apparaît dans deux partitions.

## Étiquettes

- `malicious_label` vaut `malicious` parce que la CISA publie ces valeurs comme indicateurs. Cela ne vaut pas preuve hors de ce contexte.
- `relation_type` : `shared_hash` (IOC commun annoté), `same_threat` (même objet ATT&CK, sans IOC commun) ou `none`.
- Les règles d'annotation sont dans `p1_ai/docs/ANNOTATION_GUIDE.md`. La double annotation humaine reste à faire.
