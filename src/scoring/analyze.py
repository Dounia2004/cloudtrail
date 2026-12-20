"""Analyse d'une entrée NOUVELLE avec le modèle déjà entraîné (aucun réentraînement).

C'est le scénario de démonstration : un fichier de logs que ni les règles ni le modèle n'ont
jamais vu est ingéré, analysé, puis affiché dans le dashboard. Le modèle est celui sauvegardé
par `python scripts/bootstrap.py` (dossier `models/`).

Utilisation (depuis la racine du projet) :
    python -m src.scoring.analyze --logs data/demo_new/cloudtrail_logs.json
    python -m src.scoring.analyze --logs ... --labels data/demo_new/labels.csv   # + métriques
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

import pandas as pd

from src import audit
from src.detection.engine import run_rules
from src.detection.ml.features import build_features
from src.detection.ml.train import Model, load, score_windows
from src.evaluation.metrics import compute_metrics
from src.ingestion.models import load_events
from src.scoring.correlation import correlate
from src.scoring.scoring import ML_ONLY_CAP, ML_THRESHOLD, build_alerts, window_scores
from src.storage.db import connect, init_db, insert_events


def analyze(
    events: list,
    model: Model,
    window: str = "1h",
    ml_threshold: int = ML_THRESHOLD,
    ml_only_cap: int = ML_ONLY_CAP,
):
    """Règles + modèle déjà entraîné sur des événements jamais vus."""
    features = build_features(events, window)
    alerts = run_rules(events)
    ml = score_windows(model, features)
    scores = window_scores(features, alerts, ml, window, ml_threshold, ml_only_cap)
    final = build_alerts(alerts, scores, window, ml_threshold)
    return features, scores, final, correlate(final)


def replace_database(events: list) -> int:
    """Remplace le contenu de la base par la nouvelle entrée (pour la chronologie)."""
    conn = connect()
    try:
        init_db(conn)
        conn.execute("DELETE FROM events")
        conn.commit()
        return insert_events(conn, events)
    finally:
        conn.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyse une entrée nouvelle (sans réentraîner)")
    ap.add_argument("--logs", required=True, help="logs CloudTrail JSON jamais vus")
    ap.add_argument("--labels", default=None, help="étiquettes (optionnel : active les métriques)")
    ap.add_argument("--model-dir", type=Path, default=Path("models"))
    ap.add_argument("--window", default="1h")
    ap.add_argument("--ml-threshold", type=int, default=85)
    ap.add_argument("--ml-only-cap", type=int, default=ML_ONLY_CAP)
    ap.add_argument("--out", type=Path, default=Path("data/output"))
    ap.add_argument("--keep-db", action="store_true", help="ne pas remplacer la base SQLite")
    args = ap.parse_args()

    if not (args.model_dir / "isolation_forest.joblib").exists():
        raise SystemExit("Modèle introuvable : lancez d'abord python scripts/bootstrap.py")
    model = load(args.model_dir)
    events, rejected = load_events(args.logs, args.labels)
    if not events:
        raise SystemExit("Aucun événement valide dans le fichier fourni.")

    features, scores, final, incidents = analyze(
        events, model, args.window, args.ml_threshold, args.ml_only_cap
    )

    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in (("alerts.json", final), ("incidents.json", incidents)):
        text = json.dumps(data, indent=2, ensure_ascii=False)
        (args.out / name).write_text(text, encoding="utf-8")
    (args.out / "live_alerts.json").unlink(missing_ok=True)  # un rejeu précédent est obsolète
    stored = 0 if args.keep_db else replace_database(events)

    audit.record_many(
        [
            {
                "kind": "run",
                "mode": "analyse d'une entrée nouvelle (modèle non réentraîné)",
                "input": str(args.logs),
                "input_sha256": audit.sha256_file(args.logs),
                "events": len(events),
                "rejected": len(rejected),
                "model_params": asdict(model.params),
                "ml_threshold": args.ml_threshold,
                "ml_only_cap": args.ml_only_cap,
                "alerts": len(final),
                "incidents": len(incidents),
            },
            *audit.decisions_from_alerts(final),
        ],
        args.out,
    )

    by_source = pd.Series([a["detection_source"] for a in final], dtype=object).value_counts()
    print(f"{len(events)} événements ({len(rejected)} rejetés), {stored} enregistrés en base")
    print(f"{len(final)} alertes, {len(incidents)} incidents -> {args.out}")
    print(f"Alertes par source : {by_source.to_dict()}")
    if args.labels:
        print(f"\nMétriques sur {len(features)} fenêtres, toutes jamais vues par le modèle :")
        for threshold in (50, 70):
            m = compute_metrics(
                features["is_attack"], (scores["risk_score"] >= threshold).astype(int)
            )
            print(
                f"  seuil >= {threshold}: precision={m['precision']:.2f} "
                f"recall={m['recall']:.2f} F1={m['f1']:.2f} FPR={m['fpr']:.1%}"
            )


if __name__ == "__main__":
    main()
