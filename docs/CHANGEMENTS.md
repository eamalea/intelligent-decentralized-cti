# Modifications apportées lors de la finalisation

État de départ : branche `main`, commit `89f618d`. Le module IA et une première version du contrat existaient. Les volets MISP,
API, interface, score et corrélation étaient vides.

## Conservé

- `p1_ai/` : extraction d'IOC, classification TF-IDF et régression logistique, MITRE, corpus, modèles et tests. Les métriques
  annoncées ont été retrouvées à l'identique, y compris après réentraînement.
- Contrat : enregistrement des organisations, soumission, vote unique, interdiction de l'auto-validation, événements.
- `cti_hash.py` : canonicalisation RFC 8785 et SHA-256, déplacé dans `backend/blockchain/`.

## Corrigé

| Problème | Correction |
|---|---|
| L'exemple du cahier des charges (`attack.example`) ne donnait aucun IOC : domaine réservé inconnu de la liste publique | Domaines réservés acceptés et signalés, avec un test |
| La compilation Solidity échouait sans accès à `binaries.soliditylang.org` | Compilateur fourni par npm, version figée |
| Une même empreinte pouvait être soumise plusieurs fois | Empreinte unique, avec un second tour encadré |
| Un rapport sans second vote restait en attente indéfiniment | Délai de vote, `finalizeReport`, statut `Incomplete` |
| Un vote de l'émetteur était refusé avec un motif imprécis | Motif `Self-validation forbidden` |
| L'adresse du contrat devait être recopiée à la main | Fichier de déploiement lu par l'API |
| Commentaires de `p1_ai` citant des fichiers inexistants | Références corrigées |

## Ajouté

- **Contrat** : réputation bornée et motivée, `verifyReport`, `getVote`, réputation figée à la soumission. 20 tests.
- **Backend** : API FastAPI authentifiée, orchestration, base SQLite, journal d'audit, erreurs typées.
- **MISP** : adaptateurs réel et simulé derrière la même interface, testés par la même suite.
- **Web3.py** : soumission, votes, clôture, historique, traduction des refus du contrat, détection d'un nœud redémarré.
- **Score** explicable et **corrélation** évaluée sur des paires annotées.
- **Interface** Streamlit : tableau de bord, import, analyse, MISP, votes, intégrité, score, corrélations, réputation, évaluation.
- **Données** : corpus de 80 rapports au format demandé, relations annotées, exemples de démonstration.
- **Scripts** : configuration, lancement, démonstration, remise à zéro, évaluation, construction du corpus.

## Choix à connaître pour la soutenance

- `p1_ai/` garde son dossier au lieu d'être réparti dans `backend/nlp`, `ml` et `mitre` : il est autonome, testé et
  documenté. `backend/analysis.py` fait le lien.
- La réputation évolue sur la chaîne, pas dans la base : personne ne peut la modifier sans vote.
- Une technique « corroborée » s'appelle `confirmed` dans `p1_ai`. L'interface évite ce mot, car un mot-clé n'est pas une preuve.
