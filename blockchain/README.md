# Module blockchain

Le contrat `CTIValidation` enregistre l'empreinte SHA-256 d'un rapport, son émetteur, les votes, la décision et la réputation des
organisations. Aucun contenu de rapport n'est écrit sur la chaîne.

## Commandes

```bash
npm ci                  # installation, compilateur Solidity compris
npm test                # 20 tests, sans nœud à lancer
npm run node            # nœud local, à laisser ouvert
npm run deploy:local    # déploiement, dans un second terminal
```

Le déploiement utilise le premier compte Hardhat comme administrateur et les trois suivants comme organisations A, B et C.
Il écrit `deployments/localhost.json` (adresse, ABI, comptes). Ces comptes sont publics : ne jamais les utiliser sur un vrai réseau.

Le délai de vote est de 7 jours. Pour le changer, définir `VOTING_PERIOD_SECONDS` avant le déploiement.

## Règles de validation

1. Seul l'administrateur enregistre les organisations, au nombre de trois exactement.
2. L'émetteur ne vote pas. Les deux autres organisations sont les validateurs, fixés à la soumission.
3. Un seul vote par organisation, non modifiable.
4. La décision est prise au second vote :

| Votes | Statut |
|---|---|
| 2 favorables | `Validated` |
| 2 défavorables | `Rejected` |
| 1 favorable, 1 défavorable | `Disputed` |
| Moins de 2 votes après le délai, puis `finalizeReport` | `Incomplete` |

5. Une empreinte n'est acceptée qu'une fois. Après `Disputed` ou `Incomplete`, l'émetteur peut relancer **un** second tour. Un
   second désaccord est définitif.

## Réputation

Départ à 50, bornée entre 10 et 90 : personne ne domine durablement ni n'est exclu définitivement.

| Événement | Variation |
|---|---|
| Rapport validé | émetteur +5 |
| Rapport rejeté | émetteur −8 |
| Vote conforme à la décision | validateur +2 |
| Vote manquant à l'échéance | validateur −2 |
| Désaccord | aucune : rien ne dit qui a tort |

Chaque variation émet `ReputationChanged` avec son motif, ce qui permet d'expliquer l'évolution.

## Interface du contrat

| Fonction | Rôle |
|---|---|
| `registerOrganization(address)` | Enregistrer une organisation (administrateur) |
| `submitReport(bytes32)` | Soumettre une empreinte |
| `voteReport(uint256, bool)` | Voter |
| `finalizeReport(uint256)` | Clôturer un vote incomplet après le délai |
| `verifyReport(uint256, bytes32)` | Comparer une empreinte recalculée |
| `getReport`, `getReportStatus`, `getVote`, `getReputation`, `getOrganizations` | Lire |

Événements : `OrganizationRegistered`, `ReportSubmitted`, `VoteCast`, `ReportFinalized`, `ReputationChanged`.

L'adaptateur Python est dans `backend/blockchain/client.py` et la canonicalisation dans `backend/blockchain/canonical.py`.
