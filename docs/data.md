# Données : sources, schéma, partition et préparation

## Sources et conditions d'utilisation

| Jeu | Origine | Licence ou conditions | Usage |
|---|---|---|---|
| **Logs synthétiques** | Générés par `scripts/generate_data.py` (ce dépôt) | MIT (celle du dépôt) ; valeurs entièrement fictives (compte `123456789012`, IP `203.0.113.x`, `198.51.100.x`, `192.0.2.x`) | Entraînement, test, démonstration |
| **Fixtures** | Créées par `scripts/make_fixtures.py` : 249 événements dont 64 d'attaque | MIT | Tests automatisés |
| **Logs publics flaws.cloud** | Summit Route (Scott Piper), « Public dataset of CloudTrail logs from flaws.cloud », 2020. Lien : https://summitroute.com/downloads/flaws_cloudtrail_logs.tar (environ 1,9 million d'événements anonymisés, 2017-2020, 252 Mo) | **Licence non précisée par l'auteur.** Le jeu est téléchargé à la demande dans `data/public/` (ignoré par Git) et jamais redistribué | Contrôle de robustesse uniquement (non étiqueté) |

Aucun scan ni test n'est effectué sur une cible tierce : seuls des scénarios fictifs et des données publiques sont utilisés.

## Schéma

**Logs CloudTrail bruts** (`cloudtrail_logs.json`, format `{"Records": [...]}`) : `eventVersion`, `userIdentity`, `eventTime`, `eventSource`, `eventName`, `awsRegion`, `sourceIPAddress`, `userAgent`, `requestParameters`, `responseElements`, `additionalEventData`, `errorCode`, `eventID`, `eventType` (9 obligatoires, 5 facultatifs).

**Étiquettes** (`labels.csv`) : `eventID`, `scenario` (nom du scénario, `normal` ou `benign_*`), `is_attack` (1 = événement d'attaque, 0 sinon). Scénarios d'attaque : `privilege_escalation`, `credential_abuse`, `iam_recon`, `defense_evasion`, `s3_exfiltration`, `no_mfa_login`, `persistence_access_key`, `crypto_mining`. Scénarios bénins : `benign_audit_tool`, `benign_backup_job`, `benign_new_employee`, `benign_typo_logins`, `benign_vpn_login`.

**Table SQLite `events`** (16 colonnes, clé `event_id`) : voir `docs/contracts.md`.

**Features** (`features.csv`, une ligne par identité et par heure) :
- clés : `identity`, `window_start` ;
- 16 features : `n_events`, `n_event_types`, `n_services`, `n_iam_read`, `n_iam_write`, `n_s3_read`, `n_login_failures`, `n_login_no_mfa`, `n_errors`, `error_rate`, `n_distinct_ips`, `n_new_ips`, `n_distinct_regions`, `n_off_region_events`, `hour`, `is_weekend` ;
- étiquettes (jamais données au modèle) : `is_attack`, `scenario`, `n_attack_events`.

## Méthode de partition train/test

Détail dans `docs/ml_protocol.md`. En résumé :
1. **Séparation par identité**, jamais par ligne : une identité est entièrement dans le train ou entièrement dans le test (évite la fuite de données).
2. **Scénario non vu** : toutes les identités touchées par `persistence_access_key` vont dans le test ; ce scénario n'apparaît jamais à l'entraînement.
3. Les autres identités sont réparties 70 % / 30 %, en conservant la proportion d'attaques ; graine 42.
4. L'Isolation Forest est entraîné sur les **fenêtres normales** du train uniquement.
5. Le réglage éventuel des hyperparamètres utilise une validation interne (25 % des identités du train) : le test n'est jamais utilisé pour choisir.
6. Jeu d'évaluation : graine 7, 5 530 événements ; test : 1 889 fenêtres dont 57 d'attaque.

**Entrée nouvelle pour la démonstration** : `python scripts/demo_new_input.py` génère un jeu avec une autre graine (2026), donc jamais vu ni par le modèle ni pendant l'évaluation, et l'analyse avec le modèle déjà entraîné (aucun réentraînement).

## Scripts de préparation

| Script | Rôle |
|---|---|
| `scripts/generate_data.py` | Génère les logs et les étiquettes (`--extended`, `--seed`, `--attack-repeats`, `--users`, `--days`) |
| `scripts/make_fixtures.py` | Recrée les fixtures de test |
| `python -m src.ingestion.run` | Valide, normalise et stocke dans SQLite |
| `python -m src.detection.ml.features` | Calcule les features |
| `scripts/bootstrap.py` | Enchaîne génération, ingestion, entraînement et alertes |
| `scripts/download_public_data.py` | Télécharge un échantillon des logs flaws.cloud |
| `scripts/demo_new_input.py` | Prépare l'entrée nouvelle de la démonstration |
