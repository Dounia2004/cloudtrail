"""Prépare la démonstration sur une entrée NOUVELLE, jamais vue à l'entraînement.

1. génère de nouveaux logs avec une graine différente de celle de l'entraînement (7) ;
2. les fait analyser par les règles et par le modèle déjà entraîné (sans réentraînement) ;
3. remplace la base et les alertes : l'API et le dashboard affichent la nouvelle entrée.

Utilisation :
    python scripts/demo_new_input.py                # graine 2026
    python scripts/demo_new_input.py --seed 31      # une autre entrée
Prérequis : python scripts/bootstrap.py (entraîne et sauvegarde le modèle).
"""
import argparse
import subprocess
import sys
from pathlib import Path

OUT = Path("data/demo_new")


def main() -> None:
    parser = argparse.ArgumentParser(description="Démonstration sur une entrée nouvelle")
    parser.add_argument("--seed", default="2026", help="graine différente de 7")
    args = parser.parse_args()
    if args.seed == "7":
        raise SystemExit("La graine 7 est celle de l'entraînement : choisissez-en une autre.")

    steps = [
        [
            "scripts/generate_data.py", "--extended", "--seed", args.seed,
            "--attack-repeats", "3", "--out", str(OUT),
        ],
        [
            "-m", "src.scoring.analyze", "--logs", str(OUT / "cloudtrail_logs.json"),
            "--labels", str(OUT / "labels.csv"),
        ],
    ]  # fmt: skip
    for step in steps:
        subprocess.run([sys.executable, *step], check=True)
    print("\nEntrée nouvelle analysée. Ouvrez le dashboard (http://localhost:8501).")


if __name__ == "__main__":
    main()
