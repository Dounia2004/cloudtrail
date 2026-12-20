# Journal d'audit : traçabilité des résultats et des décisions

Le produit trace ce qu'il fait dans `data/output/audit.jsonl` (une ligne JSON par entrée, en
ajout seul : rien n'est jamais effacé). Chaque entrée est horodatée (UTC).

## Ce qui est tracé

**`run`** : une exécution du pipeline.

| Champ | Contenu |
|---|---|
| `mode` | entraînement et analyse, ou analyse d'une entrée nouvelle (modèle non réentraîné) |
| `input`, `input_sha256` | fichier analysé et son empreinte SHA-256 : prouve quelle donnée a été utilisée |
| `events`, `rejected` | nombre d'événements valides et rejetés |
| `model_params`, `model_file` | paramètres de l'Isolation Forest (arbres, contamination, graine) |
| `ml_threshold`, `ml_only_cap` | seuil ML et plafond d'une alerte ML seule |
| `alerts`, `incidents` | nombre d'alertes et d'incidents produits |

**`decision`** : une alerte produite, avec l'explication de son score.

```json
{"kind": "decision", "alert_id": "a-0136", "identity": "user05", "rule_id": "IAM-001",
 "source": "combined", "score": 100,
 "explanation": "règle IAM-001 (score de base 95) ; ML 92 >= seuil 85 : confirmation (+10) -> score 100 (critique)"}
```

Une alerte portée par le ML seul s'explique ainsi : « aucune règle ; score ML 86 >= seuil 85 ;
alerte ML seule plafonnée -> score 59 (moyenne) ».

## Où le consulter

- **Fichier** : `data/output/audit.jsonl`.
- **API** : `GET /audit` (filtres `kind=run` ou `kind=decision`, `limit`).
- **Dashboard** : encadré « Journal d'audit » ; la colonne `explanation` du tableau d'alertes.
- **Journal d'accès** : uvicorn trace chaque requête reçue par l'API.

## Reproductibilité

Les graines sont fixées (42 pour le modèle, 7 pour le jeu d'évaluation) et l'empreinte
SHA-256 de l'entrée figure dans chaque `run` : relancer le même fichier avec les mêmes
paramètres donne les mêmes décisions.
