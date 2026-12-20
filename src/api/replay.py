
"""Rejeu continu des alertes pour une démonstration quasi temps réel."""
from __future__ import annotations

import argparse
import json
import os
import time
from collections.abc import Callable

import pandas as pd

from src import audit
from src.api.store import ALERTS_FILE, LIVE_FILE, output_dir


def plan_delays(alerts: list[dict], speed: float, max_delay: float) -> list[float]:
    """Délai réel entre deux alertes."""
    delays, previous = [], None

    for alert in alerts:
        start = pd.to_datetime(alert["first_seen"], utc=True)
        gap = 0.0 if previous is None else max(
            (start - previous).total_seconds(), 0.0
        )
        delays.append(min(gap / speed, max_delay))
        previous = start

    return delays


def _write(items: list[dict]) -> None:
    path = output_dir() / LIVE_FILE
    tmp = path.with_name(f"{path.stem}_{os.getpid()}.tmp")

    tmp.write_text(
        json.dumps(items, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    for attempt in range(30):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 29:
                raise
            time.sleep(0.2)


def reset() -> bool:
    path = output_dir() / LIVE_FILE

    if path.exists():
        path.unlink()
        return True

    return False


def run(
    speed: float = 3600.0,
    max_delay: float = 3.0,
    identity: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    loop: bool = False,
) -> int:
    if speed <= 0:
        raise ValueError("speed doit être supérieur à 0.")

    if max_delay < 0:
        raise ValueError("max_delay ne peut pas être négatif.")

    source = output_dir() / ALERTS_FILE
    alerts = (
        json.loads(source.read_text(encoding="utf-8"))
        if source.exists()
        else []
    )

    if identity:
        alerts = [a for a in alerts if a["identity"] == identity]

    alerts.sort(
        key=lambda a: pd.to_datetime(a["first_seen"], utc=True)
    )

    if not alerts:
        print("Aucune alerte à rejouer.")
        return 0

    delays = plan_delays(alerts, speed, max_delay)

    output_dir().mkdir(parents=True, exist_ok=True)

    published: list[dict] = []
    _write(published)

    total = 0
    cycle = 0

    while True:
        cycle += 1

        if cycle > 1:
            published.clear()
            _write(published)

        print(f"\n===== CYCLE {cycle} : {len(alerts)} alertes =====")

        for alert, delay in zip(alerts, delays, strict=True):
            sleep(delay)

            
            published.append(alert)
            total += 1

            _write(published)
            entries = audit.decisions_from_alerts([alert])
            entries[0]["origin"] = "replay"
            entries[0]["cycle"] = cycle
            audit.record_many(entries)

            print(
                f"[Cycle {cycle} | Total {total}] "
                f"{alert['alert_id']} {alert['identity']} "
                f"{alert['rule_id']} score={alert['score']}",
                flush=True,
            )

        print(f"===== FIN DU CYCLE {cycle} =====", flush=True)

        if not loop:
            return total


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Rejoue les alertes avec un délai simulé."
    )

    ap.add_argument(
        "--speed",
        type=float,
        default=3600.0,
        help="1 h simulée = 3600/speed secondes réelles",
    )

    ap.add_argument(
        "--max-delay",
        type=float,
        default=3.0,
        help="Attente maximale entre deux alertes (secondes)",
    )

    group = ap.add_mutually_exclusive_group()
    group.add_argument("--identity", default=None)
    group.add_argument(
        "--all-identities",
        action="store_true",
        help="Rejouer toutes les identités (défaut)",
    )

    ap.add_argument("--loop", action="store_true")
    ap.add_argument("--reset", action="store_true")

    args = ap.parse_args()

    if args.reset:
        print(
            "rejeu supprimé" if reset()
            else "aucun rejeu en cours"
        )
        return

    try:
        n = run(
            speed=args.speed,
            max_delay=args.max_delay,
            identity=args.identity,
            loop=args.loop,
        )

        print(f"{n} alertes rejouées.")

    except KeyboardInterrupt:
        print("\nRejeu arrêté manuellement.")
        print("Les alertes publiées restent disponibles.")
    

if __name__ == "__main__":
    main()
