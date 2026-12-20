"""Analyse des erreurs : quelles fenêtres sont mal classées, par qui, et pourquoi.

Pour chaque approche (règles, Isolation Forest, combiné) : les faux positifs (activité
normale ou bénigne signalée à tort) et les faux négatifs (attaque ratée), regroupés par
scénario, avec les règles déclenchées. Complète `compare.py`, qui donne seulement des totaux.

Utilisation (depuis la racine du projet) :
    python -m src.evaluation.errors --unseen persistence_access_key --out docs/error_analysis.md
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

from src.detection.engine import run_rules
from src.detection.ml.features import build_features
from src.detection.ml.split import LABEL_COL, SCENARIO_COL, UNSEEN_SCENARIO, split_by_identity
from src.detection.ml.train import Params, predict, train
from src.evaluation.compare import _covered_keys, _get, _window_keys, alerts_to_windows, combine
from src.evaluation.metrics import to_markdown
from src.ingestion.models import load_events


def rules_per_window(alerts: list, windows: pd.DataFrame, window: str = "1h") -> pd.Series:
    """Les règles qui ont signalé chaque fenêtre (texte vide si aucune)."""
    fired: dict[tuple, set[str]] = {}
    for alert in alerts:
        for key in _covered_keys(alert, window):
            fired.setdefault(key, set()).add(str(_get(alert, "rule_id")))
    keys = _window_keys(windows)
    return keys.map(lambda k: ", ".join(sorted(fired.get(k, set()))))


def error_frames(test: pd.DataFrame, pred: pd.Series, rules: pd.Series) -> dict[str, pd.DataFrame]:
    """Faux positifs et faux négatifs d'une approche, avec scénario et règles."""
    detail = test[["identity", "window_start", SCENARIO_COL]].assign(règles=rules)
    wrong_pos = (pred == 1) & (test[LABEL_COL] == 0)
    wrong_neg = (pred == 0) & (test[LABEL_COL] == 1)
    return {"faux_positifs": detail[wrong_pos], "faux_negatifs": detail[wrong_neg]}


def by_scenario(frame: pd.DataFrame) -> pd.DataFrame:
    if frame.empty:
        return pd.DataFrame(columns=["scénario", "fenêtres"])
    counts = frame[SCENARIO_COL].value_counts()
    return counts.rename_axis("scénario").reset_index(name="fenêtres")


def build_report(test: pd.DataFrame, preds: dict[str, pd.Series], rules: pd.Series) -> str:
    parts = ["# Analyse des erreurs", ""]
    parts.append(
        f"Jeu de test : {len(test)} fenêtres, dont {int(test[LABEL_COL].sum())} d'attaque. "
        "Un faux positif est une fenêtre normale ou bénigne signalée à tort ; un faux négatif "
        "est une attaque ratée."
    )
    for name, pred in preds.items():
        frames = error_frames(test, pred, rules)
        fp, fn = frames["faux_positifs"], frames["faux_negatifs"]
        parts += ["", f"## {name}", "", f"{len(fp)} faux positifs, {len(fn)} faux négatifs."]
        if len(fp):
            parts += ["", "Faux positifs par scénario :", "", to_markdown(by_scenario(fp))]
        if len(fn):
            parts += ["", "Faux négatifs par scénario :", "", to_markdown(by_scenario(fn))]
        if name == "règles" and (len(fp) or len(fn)):
            both = [fp.assign(erreur="faux positif"), fn.assign(erreur="faux négatif")]
            detail = pd.concat(both).reset_index(drop=True)
            detail["window_start"] = detail["window_start"].astype(str)
            parts += ["", "Détail des erreurs des règles :", "", to_markdown(detail)]
    return "\n".join(parts) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyse des erreurs (règles, ML, combiné)")
    ap.add_argument("--logs", default="data/generated_ml/cloudtrail_logs.json")
    ap.add_argument("--labels", default="data/generated_ml/labels.csv")
    ap.add_argument("--window", default="1h")
    ap.add_argument("--unseen", default=UNSEEN_SCENARIO)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    events, _ = load_events(args.logs, args.labels)
    features = build_features(events, args.window)
    alerts = run_rules(events)
    split = split_by_identity(features, args.unseen)
    test = split.test
    iso = train(split.train, Params())
    rule_pred = alerts_to_windows(alerts, test, args.window)
    ml_pred = predict(iso, test)
    preds = {
        "règles": rule_pred,
        "isolation_forest": ml_pred,
        "combiné": combine(rule_pred, ml_pred),
    }
    report = build_report(test, preds, rules_per_window(alerts, test, args.window))
    print(report)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"Rapport écrit dans {args.out}")


if __name__ == "__main__":
    main()
