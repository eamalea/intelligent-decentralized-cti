# Résultats d'évaluation

Fichier généré par `python scripts/evaluate.py`. Ne pas modifier à la main.

## Classification (TF-IDF + régression logistique)

### Test ATT&CK (197 extraits, groupes jamais vus)

Accuracy 0.959 · Precision macro 0.955 · Recall macro 0.943 · **F1 macro 0.949**

| Catégorie | Precision | Recall | F1 | Documents |
|---|---|---|---|---|
| phishing | 0.969 | 0.939 | 0.954 | 33 |
| ransomware | 0.895 | 0.895 | 0.895 | 19 |
| malware | 0.958 | 0.974 | 0.966 | 117 |
| vulnerability_exploitation | 1.000 | 0.964 | 0.982 | 28 |

Avec abstention (`uncertain`) : 85% des documents reçoivent une catégorie, avec une accuracy de 0.982.

Matrice de confusion (lignes : classe réelle, colonnes : classe prédite) :

| | phishing | ransomware | malware | vulnerability_exploitation |
|---|---|---|---|---|
| **phishing** | 31 | 0 | 2 | 0 |
| **ransomware** | 0 | 17 | 2 | 0 |
| **malware** | 1 | 2 | 114 | 0 |
| **vulnerability_exploitation** | 0 | 0 | 1 | 27 |

### Test externe CISA (40 avis réels)

Accuracy 0.900 · Precision macro 0.740 · Recall macro 0.727 · **F1 macro 0.733**

| Catégorie | Precision | Recall | F1 | Documents |
|---|---|---|---|---|
| phishing | 0.500 | 0.500 | 0.500 | 2 |
| ransomware | 0.958 | 1.000 | 0.979 | 23 |
| malware | 0.500 | 0.500 | 0.500 | 4 |
| vulnerability_exploitation | 1.000 | 0.909 | 0.952 | 11 |

Avec abstention (`uncertain`) : 78% des documents reçoivent une catégorie, avec une accuracy de 1.000.

Matrice de confusion (lignes : classe réelle, colonnes : classe prédite) :

| | phishing | ransomware | malware | vulnerability_exploitation |
|---|---|---|---|---|
| **phishing** | 1 | 0 | 1 | 0 |
| **ransomware** | 0 | 23 | 0 | 0 |
| **malware** | 1 | 1 | 2 | 0 |
| **vulnerability_exploitation** | 0 | 0 | 1 | 10 |

![Matrices de confusion](confusion_matrix.png)

## Extraction des IOC

| Jeu | Documents | Precision | Recall | F1 |
|---|---|---|---|---|
| Cas limites synthétiques | 25 | 1.000 | 1.000 | 1.000 |
| Avis CISA (IOC publiés par les auteurs) | 45 | 0.895 | 0.975 | 0.933 |

Détail par type sur les avis CISA :

| Type | Precision | Recall | F1 |
|---|---|---|---|
| ipv4 | 0.894 | 0.997 | 0.943 |
| domain | 0.838 | 0.927 | 0.880 |
| url | 0.717 | 0.833 | 0.771 |
| md5 | 0.980 | 0.998 | 0.989 |
| sha256 | 0.940 | 1.000 | 0.969 |

## Corrélation entre rapports

40 paires de `data/annotated/relations.csv`, seuil 0.2. Precision 0.750 · Recall 0.300 · F1 0.429.

| Relation annotée | Paires | Signalées comme liées |
|---|---|---|
| none | 30 | 1 |
| same_threat | 7 | 0 |
| shared_hash | 3 | 3 |
