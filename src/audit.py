"""Journal d'audit : trace des exécutions et des décisions (fichier JSON Lines).

Chaque ligne est un objet JSON horodaté. Deux types d'entrées :
  - `run` : une exécution du pipeline (entrée utilisée et son empreinte SHA-256, paramètres,
    modèle, nombre d'alertes) ;
  - `decision` : une alerte produite, avec son score et l'explication de ce score.
Le fichier est en ajout seul (`audit.jsonl`, dans le dossier de sortie) : on n'efface jamais.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from src.api.store import output_dir

AUDIT_FILE = "audit.jsonl"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str | Path) -> str | None:
    """Empreinte d'un fichier d'entrée, pour prouver quelle donnée a été analysée."""
    path = Path(path)
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def record_many(entries: list[dict], directory: Path | None = None) -> int:
    folder = directory or output_dir()
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / AUDIT_FILE).open("a", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps({"ts": _now(), **entry}, ensure_ascii=False) + "\n")
    return len(entries)


def record(kind: str, directory: Path | None = None, **fields) -> int:
    return record_many([{"kind": kind, **fields}], directory)


def read(kind: str | None = None, limit: int = 100) -> list[dict]:
    path = output_dir() / AUDIT_FILE
    if not path.exists():
        return []
    items = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    if kind:
        items = [i for i in items if i.get("kind") == kind]
    return items[-limit:]


def decisions_from_alerts(alerts: list[dict]) -> list[dict]:
    """Une entrée `decision` par alerte finale."""
    return [
        {
            "kind": "decision",
            "alert_id": a["alert_id"],
            "identity": a["identity"],
            "rule_id": a["rule_id"],
            "source": a["detection_source"],
            "score": a["score"],
            "explanation": a.get("explanation", ""),
        }
        for a in alerts
    ]
