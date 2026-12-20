# Analyse des erreurs

Jeu de test : 1889 fenêtres, dont 57 d'attaque. Un faux positif est une fenêtre normale ou bénigne signalée à tort ; un faux négatif est une attaque ratée.

## règles

6 faux positifs, 1 faux négatifs.

Faux positifs par scénario :

| scénario | fenêtres |
|---|---|
| benign_backup_job | 2 |
| benign_vpn_login | 2 |
| benign_new_employee | 2 |

Faux négatifs par scénario :

| scénario | fenêtres |
|---|---|
| crypto_mining | 1 |

Détail des erreurs des règles :

| identity | window_start | scenario | règles | erreur |
|---|---|---|---|---|
| alice | 2026-11-17 02:00:00+00:00 | benign_backup_job | S3-001 | faux positif |
| alice | 2026-11-27 13:00:00+00:00 | benign_vpn_login | AUTH-003 | faux positif |
| user08 | 2026-11-29 13:00:00+00:00 | benign_vpn_login | AUTH-003 | faux positif |
| user14 | 2026-11-13 02:00:00+00:00 | benign_backup_job | S3-001 | faux positif |
| user17 | 2026-11-17 09:00:00+00:00 | benign_new_employee | IAM-005 | faux positif |
| user17 | 2026-11-21 09:00:00+00:00 | benign_new_employee | IAM-005 | faux positif |
| user12 | 2026-11-28 16:00:00+00:00 | crypto_mining |  | faux négatif |

## isolation_forest

84 faux positifs, 29 faux négatifs.

Faux positifs par scénario :

| scénario | fenêtres |
|---|---|
| normal | 77 |
| benign_vpn_login | 3 |
| benign_backup_job | 2 |
| benign_new_employee | 2 |

Faux négatifs par scénario :

| scénario | fenêtres |
|---|---|
| persistence_access_key | 7 |
| no_mfa_login | 7 |
| defense_evasion | 6 |
| privilege_escalation | 6 |
| crypto_mining | 2 |
| credential_abuse | 1 |

## combiné

84 faux positifs, 0 faux négatifs.

Faux positifs par scénario :

| scénario | fenêtres |
|---|---|
| normal | 77 |
| benign_vpn_login | 3 |
| benign_backup_job | 2 |
| benign_new_employee | 2 |
