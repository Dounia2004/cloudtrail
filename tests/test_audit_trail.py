"""Traçabilité : journal d'audit, explication des décisions, analyse d'une entrée nouvelle."""
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from src import audit
from src.api.main import app
from src.detection.ml.features import FEATURE_COLUMNS
from src.detection.ml.train import train
from src.ingestion.models import load_events
from src.scoring.analyze import analyze

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def out(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_OUTPUT_DIR", str(tmp_path))
    return tmp_path


def test_record_and_read_round_trip(out):
    audit.record("run", events=3)
    audit.record_many([{"kind": "decision", "alert_id": "a-0001"}])
    items = audit.read()
    assert [i["kind"] for i in items] == ["run", "decision"]
    assert all("ts" in i for i in items)
    assert audit.read(kind="decision")[0]["alert_id"] == "a-0001"
    assert len(audit.read(limit=1)) == 1


def test_journal_is_append_only(out):
    audit.record("run", n=1)
    audit.record("run", n=2)
    lines = (out / audit.AUDIT_FILE).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and json.loads(lines[0])["n"] == 1


def test_read_without_file_is_empty(out):
    assert audit.read() == []


def test_sha256_identifies_the_input(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("x", encoding="utf-8")
    b.write_text("y", encoding="utf-8")
    assert audit.sha256_file(a) != audit.sha256_file(b)
    assert audit.sha256_file(a) == audit.sha256_file(a)
    assert audit.sha256_file(tmp_path / "absent") is None


def test_decisions_come_from_alerts():
    alert = {
        "alert_id": "a-0001", "identity": "alice", "rule_id": "IAM-001",
        "detection_source": "rule", "score": 80, "explanation": "règle IAM-001",
    }  # fmt: skip
    (entry,) = audit.decisions_from_alerts([alert])
    assert entry["kind"] == "decision" and entry["explanation"] == "règle IAM-001"


def _synthetic_training_frame() -> pd.DataFrame:
    rng = np.random.default_rng(0)
    rows = []
    for i in range(60):
        row = {c: float(rng.poisson(3)) for c in FEATURE_COLUMNS}
        row.update({"identity": f"user{i}", "scenario": "normal", "is_attack": 0})
        rows.append(row)
    return pd.DataFrame(rows)


def test_analyze_new_input_with_a_pretrained_model():
    """Le modèle est entraîné ailleurs : l'entrée nouvelle ne le modifie pas."""
    model = train(_synthetic_training_frame())
    events, rejected = load_events(
        FIXTURES / "cloudtrail_sample.json", FIXTURES / "labels_sample.csv"
    )
    assert not rejected
    features, scores, final, incidents = analyze(events, model)
    assert len(features) == len(scores) and final and incidents
    assert all(a["explanation"] for a in final)
    assert "IAM-001" in {a["rule_id"] for a in final}


def test_every_alert_explains_its_score():
    model = train(_synthetic_training_frame())
    events, _ = load_events(FIXTURES / "cloudtrail_sample.json", FIXTURES / "labels_sample.csv")
    _, _, final, _ = analyze(events, model)
    for alert in final:
        assert str(alert["score"]) in alert["explanation"]
        assert alert["rule_id"] in alert["explanation"] or "aucune règle" in alert["explanation"]


def test_api_serves_the_audit_trail(out):
    audit.record("run", events=5)
    audit.record("decision", alert_id="a-0001")
    client = TestClient(app)
    assert len(client.get("/audit").json()) == 2
    only = client.get("/audit", params={"kind": "decision"}).json()
    assert len(only) == 1 and only[0]["alert_id"] == "a-0001"
    assert client.get("/audit", params={"limit": 0}).status_code == 422
