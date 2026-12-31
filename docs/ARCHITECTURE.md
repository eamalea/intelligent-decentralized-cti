# Architecture et règles métier

## Flux

```mermaid
flowchart LR
    UI[Streamlit] -->|HTTP, X-API-Key| API[FastAPI]
    API --> IA[p1_ai<br/>IOC, ML, MITRE]
    API --> DB[(SQLite<br/>rapports, audit)]
    API --> MISP[(MISP<br/>réel ou simulé)]
    API -->|Web3.py| SC[CTIValidation<br/>Hardhat]
```

L'interface ne parle qu'à l'API. L'API est la seule à écrire dans MISP et sur la chaîne.

| Emplacement | Contenu |
|---|---|
| Hors chaîne (SQLite, MISP) | Texte, IOC, techniques, provenance, analyse, motifs de vote |
| Sur la chaîne | Empreinte SHA-256, adresses, votes, statut, réputation |

## Cycle de vie d'un rapport

`IMPORTED → ANALYZED → PENDING → VALIDATED | REJECTED | DISPUTED | INCOMPLETE`

- L'analyse est figée dès que le rapport est publié dans MISP ou soumis : l'empreinte ne peut plus changer.
- `submit` crée l'événement MISP s'il manque, puis enregistre l'empreinte.
- `DISPUTED` et `INCOMPLETE` autorisent l'émetteur à relancer un second et dernier tour.
- Le statut local suit toujours la chaîne, seule source de vérité des décisions.

## API

Préfixe `/api/v1`. Documentation interactive : `/docs`.

| Méthode | Route | Qui | Fonction |
|---|---|---|---|
| POST | `/reports` | toutes | Importer |
| POST | `/reports/analyze` | émetteur | Analyser un rapport importé, ou importer et analyser |
| GET | `/reports`, `/reports/{id}` | toutes | Lister, consulter |
| POST, GET | `/reports/{id}/misp` | émetteur, toutes | Créer, relire l'événement MISP |
| POST | `/reports/{id}/submit` | émetteur | Soumettre à validation |
| POST | `/reports/{id}/vote` | validateurs | Voter |
| POST | `/reports/{id}/finalize` | toutes | Clôturer un vote incomplet après le délai |
| GET | `/reports/{id}/status` | toutes | Statut, votes, journal de la chaîne, score |
| POST | `/reports/{id}/verify` | toutes | Vérifier l'intégrité |
| GET | `/reports/{id}/correlations`, `/audit` | toutes | Liens potentiels, journal applicatif |
| GET | `/organizations`, `/organizations/{id}/reputation` | toutes | Réputation et historique |
| GET | `/health` | public | État des services |

Erreurs : `{"error": code, "message": texte, "details": {}}`. Codes 400, 401, 403, 404, 409, 422 et 500 du cahier des
charges, plus 502 (refus de MISP ou de la chaîne) et 503 (service indisponible).

## Empreinte canonique

Définie dans `backend/blockchain/canonical.py`. Champs : `schema`, `report_id`, `submitter`, `title`, `text`, `source`,
`source_url`, `published_at`, `category`, `iocs` (triés, sans doublon), `mitre_techniques` (triées). L'objet est sérialisé en
JSON RFC 8785, puis haché en SHA-256. Votes, statut, score et identifiant MISP en sont exclus, car ils changent.

La vérification recalcule l'empreinte de la base **et** de la copie jointe à l'événement MISP, puis interroge le contrat.

## Score de fiabilité

`S = 0,30 R + 0,30 Q + 0,40 V`, chaque composante sur 100. Ce n'est pas une probabilité de véracité.

- **R, réputation de l'émetteur.** Le contrat fige sa valeur à la soumission. Sinon, un rapport validé augmenterait R et
  le vote compterait deux fois.
- **V, votes.** Favorable 100, défavorable 0, non exprimé 50. Poids le plus fort : ce sont les seuls avis indépendants.
- **Q, qualité** :

| Critère | Points |
|---|---|
| Provenance : source 10, lien 10, date 5 | 25 |
| Texte d'au moins 200 caractères | 20 |
| Confiance moyenne des IOC exploitables | 25 |
| Confiance de la meilleure technique MITRE | 15 |
| Confiance de la classification, réduite de moitié si incertaine | 15 |
| Par incohérence détectée, au plus −20 | −5 |

## Doublons et contradictions

| Niveau | Règle |
|---|---|
| Dans un rapport | IOC normalisés puis fusionnés, nombre d'occurrences conservé |
| Entre rapports | Même contenu (casse et espaces ignorés) : import refusé (409) |
| IOC déjà connus | Recherche dans la base et dans MISP avant tout ajout ; affichés « déjà connu dans » |
| Contradictions | Alerte si un IOC est lié à une autre catégorie, ou figure dans un rapport rejeté |

## Correspondance rapport ↔ événement MISP

| Rapport | MISP |
|---|---|
| Identifiant, émetteur, source | Attributs `text`, commentaires `cti-platform:report_id`, `:submitter`, `:source` |
| Lien | Attribut `link` |
| `ipv4`, `domain`, `url`, `md5`, `sha256` | `ip-dst`, `domain`, `url`, `md5`, `sha256` |
| IOC douteux | Conservé, avec `to_ids = false` et le motif en commentaire |
| Techniques MITRE | Tags `misp-galaxy:mitre-attack-pattern="Nom - Txxxx"` |
| Catégorie | Tag `cti-platform:category="..."` |
| Représentation canonique | Pièce jointe `CTI-xxx.canonical.json` |

L'événement est limité à l'organisation (`distribution = 0`), étiqueté `tlp:amber` et non publié : élargir la diffusion reste
une décision humaine. L'identifiant MISP est conservé avec le rapport. Si l'API s'arrête entre la création et
l'enregistrement, l'événement existant est retrouvé et réutilisé.

## Corrélation

`score = 0,60 IOC + 0,20 MITRE + 0,15 texte + 0,05 temps`

- **IOC** : valeurs identiques, y compris un domaine et l'hôte d'une URL. Les IOC douteux et les hébergeurs mutualisés sont ignorés.
- **MITRE** : indice de Jaccard des techniques. **Texte** : cosinus TF-IDF. **Temps** : décroissance sur 90 jours.
- « Lien potentiel » si un IOC est commun ou si le score atteint 0,20. La catégorie est affichée, sans peser dans le score.

Le seuil a été fixé avant l'évaluation et n'a pas été réglé sur `relations.csv`.
